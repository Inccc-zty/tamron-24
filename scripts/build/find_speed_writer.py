"""Search for all reads from speed value 0x20006E1C and trace who uses it"""
import struct
from Crypto.Cipher import AES
from capstone import *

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

# Speed value is at 0x20006E1C = 0x20006DD4 + 0x48
# Search for literal 0x20006DD4 (base)
print("=== References to 0x20006DD4 (motor state base) ===")
for i in range(len(b)-4):
    if struct.unpack_from('<I', b, i)[0] == 0x20006DD4:
        print(f"  BIN+0x{i:05X}")

# Also search for 0x20006E1C directly
print("\n=== References to 0x20006E1C (speed value) ===")
for i in range(len(b)-4):
    if struct.unpack_from('<I', b, i)[0] == 0x20006E1C:
        print(f"  BIN+0x{i:05X}")

# Search for 0x20006F1D (busy flag)
print("\n=== References to 0x20006F1D (busy flag) ===")
for i in range(len(b)-4):
    if struct.unpack_from('<I', b, i)[0] == 0x20006F1D:
        print(f"  BIN+0x{i:05X}")

# Also search for [base+0x48] offset access patterns
# ldr rX, [rY, #0x48] = reads from base+0x48
# This would be encoded as: ldr rX, [rY, #0x48]
# In Thumb: ldr rX, [rY, #imm5*4] where imm5=0x12 (0x48/4=0x12)
# Encoding: 0x6800 | (rY << 3) | rX for ldr rX, [rY, #0x00-0x7C]
# We need ldr rX, [rY, #0x48] = 0x6800 | (0x12 << 6) | ...
# Let's just search for all ldr with offset 0x48

print("\n=== All code that does ldr rX, [rY, #0x48] (potential speed reads) ===")
for i in range(0, len(b)-2, 2):
    hw = struct.unpack_from('<H', b, i)[0]
    # Thumb ldr: 0110 1XXX XXXX XXXX where offset = imm5*4
    # ldr rX, [rY, #0x48]: imm5 = 0x12
    if (hw & 0xF800) == 0x6800:
        imm5 = (hw >> 6) & 0x1F
        if imm5 == 0x12:  # 0x48 offset
            rn = (hw >> 3) & 7
            rt = hw & 7
            print(f"  0x{i:05X}: ldr r{rt}, [r{rn}, #0x48]")
