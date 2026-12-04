"""Read literals used by focus function to find buffer addresses."""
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

# Literals used by focus function
# 0x3A548: ldr.w r5, [pc, #0x38c] -> PC=0x3A54C, aligned=0x3A54C, +0x38c = 0x3A8D8
# 0x3A554: ldr.w r6, [pc, #0x3a8] -> PC=0x3A558, aligned=0x3A558, +0x3a8 = 0x3A900
# 0x3A574: ldr.w r7, [pc, #0x38c] -> PC=0x3A578, aligned=0x3A578, +0x38c = 0x3A904
# 0x3A5FE: ldr r6, [pc, #0x2f8] -> PC=0x3A602, aligned=0x3A600, +0x2f8 = 0x3A8F8
# 0x3A600: ldr r7, [pc, #0x2f8] -> PC=0x3A604, aligned=0x3A604, +0x2f8 = 0x3A8FC

for lit_off in [0x3A8D8, 0x3A900, 0x3A904, 0x3A8F8, 0x3A8FC]:
    val = struct.unpack_from('<I', b, lit_off)[0]
    print(f"Literal at 0x{lit_off:05X}: 0x{val:08X}")

# Also check what 0x2DF5C does (focus send function)
from capstone import *
md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
print("\n=== Focus send function 0x2DF5C ===")
for i in md.disasm(b[0x2DF5C:0x2E010], 0x2DF5C):
    print(f"  0x{i.address:05X}: {i.bytes.hex(' '):24s} {i.mnemonic} {i.op_str}")
    if i.mnemonic == 'bx' and 'lr' in i.op_str:
        break
