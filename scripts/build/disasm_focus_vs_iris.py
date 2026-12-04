"""Disassemble focus motor function 0x3A53C and compare with iris 0x3A4DE.
Also find ALL callers of speed calc 0x3A8B6 by searching for BL/B encoding."""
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

# Disasm focus motor function 0x3A53C
print("=== Focus motor function 0x3A53C ===")
for i in md.disasm(b[0x3A53C:0x3A630], 0x3A53C):
    print(f"  0x{i.address:05X}: {i.bytes.hex(' '):24s} {i.mnemonic} {i.op_str}")

# Disasm iris step function 0x3A4DE
print("\n=== Iris step function 0x3A4DE ===")
for i in md.disasm(b[0x3A4DE:0x3A530], 0x3A4DE):
    print(f"  0x{i.address:05X}: {i.bytes.hex(' '):24s} {i.mnemonic} {i.op_str}")
