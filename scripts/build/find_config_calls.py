"""Search for all calls to 0x2DF5C (motor config send) and
find what r0 values are used. Also search for writes to buffer[6]."""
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

# Search for BL to 0x2DF5C
# BL encoding: offset = (from+4) + sign_extend(imm11<<1)
# Target = from + 4 + offset
# Let's scan all 2-byte aligned positions
print("=== Calls to 0x2DF5C ===")
for i in range(0, len(b)-4, 2):
    hw = struct.unpack_from('<H', b, i)[0]
    if (hw & 0xF800) == 0xF000:  # BL first half
        hw2 = struct.unpack_from('<H', b, i+2)[0]
        if (hw2 & 0xD000) == 0xD000:  # BL second half
            imm11 = hw & 0x7FF
            imm11h = hw2 & 0x7FF
            offset = (imm11h << 12) | (imm11 << 1)
            if imm11h & 0x400:
                offset |= 0xFF800000  # sign extend
            target = (i + 4 + offset) & 0xFFFFFFFF
            if target == 0x2DF5C:
                # Disasm surrounding context
                print(f"\n  Call at BIN+0x{i:05X}:")
                md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
                for ins in md.disasm(b[max(0,i-12):i+4], max(0,i-12)):
                    marker = " <-- BL" if ins.address == i else ""
                    print(f"    0x{ins.address:05X}: {ins.bytes.hex(' '):20s} {ins.mnemonic} {ins.op_str}{marker}")

# Also search for writes to buffer[6] (strb rX, [rY, #6])
# In the buffer init, this is at 0x3A866. Search for similar patterns.
print("\n=== Writing 0xFA to any buffer offset ===")
# movs r0, #0xfa = 4? 20 fa
for i in range(0, len(b)-2, 2):
    if b[i] == 0xFA and b[i+1] == 0x20:
        print(f"  movs r0, #0xfa at BIN+0x{i:05X}")
