"""Find all calls to 0x37E48 by disassembling"""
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

print("=== All calls to 0x37E48 ===")
for i in md.disasm(b, 0):
    if i.mnemonic == 'bl' and '0x37e4' in i.op_str:
        print(f"  0x{i.address:05X}: {i.bytes.hex(' '):20s} bl {i.op_str}")

# Also find what writes to send buffer at 0x20007EC0
print("\n=== References to 0x20007EC0 (send buffer) ===")
for i in range(len(b)-4):
    if struct.unpack_from('<I', b, i)[0] == 0x20007EC0:
        print(f"  BIN+0x{i:05X}")
