"""Disassemble around speed base references and ldr [rX,#0x48] in motor code"""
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

# Disassemble around 0x3A8D8 (speed calc function that writes to base+0x48)
print("=== 0x3A8B0-0x3A920 (speed calc function) ===")
for i in md.disasm(b[0x3A8B0:0x3A920], 0x3A8B0):
    print(f"  0x{i.address:05X}: {i.bytes.hex(' '):24s} {i.mnemonic} {i.op_str}")

# Disassemble around 0x365B6 (ldr r1, [r4, #0x48])
print("\n=== 0x36590-0x36620 (reads speed value) ===")
for i in md.disasm(b[0x36590:0x36620], 0x36590):
    print(f"  0x{i.address:05X}: {i.bytes.hex(' '):24s} {i.mnemonic} {i.op_str}")

# Disassemble around 0x36692 (ldr r2, [r1, #0x48])
print("\n=== 0x36670-0x36720 (reads speed value) ===")
for i in md.disasm(b[0x36670:0x36720], 0x36670):
    print(f"  0x{i.address:05X}: {i.bytes.hex(' '):24s} {i.mnemonic} {i.op_str}")
