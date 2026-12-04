"""Dump literal pool values and timer config"""
from capstone import *
import struct
from Crypto.Cipher import AES

KEY = bytes.fromhex('E3B0C44298FC1C149AFBF4C8996FB924')
SRC = r'PROJECT_ROOT/FirmwareData_user_AF051SF_LENS_B0202_M0301.dat'

d = open(SRC, 'rb').read()
off = 8
chunks = {}
while off + 8 <= len(d):
    ln = struct.unpack_from('>I', d, off)[0]
    cc = d[off+4:off+8].decode('latin1')
    chunks[cc] = d[off+8:off+8+ln]
    off += 8 + ln
    if cc == 'DEND': break

fdat = chunks['FDAT']
plain = bytearray()
for i in range(0, len(fdat), 1024):
    dec = AES.new(KEY, AES.MODE_ECB).decrypt(fdat[i:i+1024])
    size = struct.unpack_from('<H', dec, 2)[0] & 0x7FFF
    plain += dec[4:4+size]

BIN_START = 0x1F600
b = bytes(plain[BIN_START:])

# Check literal pool values used in timer setup
print("=== Literal pool values for timer ARR calculation ===")
# 0x3321A: ldr r0, [pc, #0x150] -> literal at 0x3336C
# 0x3321E: ldr r1, [pc, #0x150] -> literal at 0x33370
for addr in [0x3336C, 0x33370, 0x33364]:
    val = struct.unpack_from('<I', b, addr)[0]
    print(f"  0x{addr:05X}: 0x{val:08X} ({val})")

# Continue disassembly from 0x3327E
md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
print("\n=== Continued timer config at 0x3327E-0x33400 ===")
for i in md.disasm(b[0x3327E:0x33400], 0x3327E):
    print(f"  0x{i.address:05X}: {i.bytes.hex(' '):24s} {i.mnemonic} {i.op_str}")

# Also look at what 0x2F2FC does (timer config function)
print("\n=== Timer config function 0x2F2FC ===")
for i in md.disasm(b[0x2F2FC:0x2F3B0], 0x2F2FC):
    print(f"  0x{i.address:05X}: {i.bytes.hex(' '):24s} {i.mnemonic} {i.op_str}")
