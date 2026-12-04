"""Disassemble 0x37E48 (UART send) and 0x3A844 (buffer init) to map all 14 bytes"""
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
md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)

# Disassemble 0x3A844 fully (buffer init)
print("=== 0x3A844-0x3A8B0 (buffer init - writes to 0x200080D8) ===")
for i in md.disasm(b[0x3A844:0x3A8B0], 0x3A844):
    print(f"  0x{i.address:05X}: {i.bytes.hex(' '):24s} {i.mnemonic} {i.op_str}")

# Disassemble 0x37E48 (send command)
print("\n=== 0x37E48-0x37EA0 (UART send) ===")
for i in md.disasm(b[0x37E48:0x37EA0], 0x37E48):
    print(f"  0x{i.address:05X}: {i.bytes.hex(' '):24s} {i.mnemonic} {i.op_str}")

# Also look at 0x3A756 (iris move function)
print("\n=== 0x3A756-0x3A7E0 (iris move) ===")
for i in md.disasm(b[0x3A756:0x3A7E0], 0x3A756):
    print(f"  0x{i.address:05X}: {i.bytes.hex(' '):24s} {i.mnemonic} {i.op_str}")
