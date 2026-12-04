"""Search for ALL calls to 0x3A8B6 (speed calc) using proper Thumb-2 BL decode.
Also find all code that writes to [state+0x48] = 0x20006E1C."""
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

# Search for BL to 0x3A8B6
print("=== All calls to 0x3A8B6 (speed calc) ===")
for i in range(0, len(b)-4, 2):
    hw = struct.unpack_from('<H', b, i)[0]
    if (hw & 0xF800) == 0xF000:
        hw2 = struct.unpack_from('<H', b, i+2)[0]
        if (hw2 & 0xD000) == 0xD000:
            imm11 = hw & 0x7FF
            imm11h = hw2 & 0x7FF
            offset = (imm11h << 12) | (imm11 << 1)
            if imm11h & 0x400:
                offset = offset - (1 << 23)
            target = (i + 4 + offset) & 0xFFFFFFFF
            if target == 0x3A8B6:
                print(f"\n  Call at BIN+0x{i:05X}:")
                for ins in md.disasm(b[max(0,i-10):i+4], max(0,i-10)):
                    m = " <-- BL" if ins.address == i else ""
                    print(f"    0x{ins.address:05X}: {ins.bytes.hex(' '):20s} {ins.mnemonic} {ins.op_str}{m}")

# Also search for STR to [rX, #0x48] near ldr of 0x20006DD4
print("\n=== References to speed value 0x20006E1C (state+0x48) ===")
# 0x20006E1C = 0x20006DD4 + 0x48
# Search for literal pool entries containing 0x20006E1C
target_bytes = struct.pack('<I', 0x20006E1C)
pos = 0
while True:
    pos = b.find(target_bytes, pos)
    if pos < 0: break
    print(f"  Literal 0x20006E1C at BIN+0x{pos:05X}")
    pos += 1

# Search for direct writes to state+0x48
# state base 0x20006DD4, offset 0x48 = 0x20006E1C
# ldr rX, =0x20006DD4 followed by str rY, [rX, #0x48]
print("\n=== Writing to [reg+0x48] (speed value) ===")
for i in range(0, len(b)-4, 2):
    # strh rX, [rY, #0x48] = 80 ?? format
    # strh r0, [r1, #0x48] = 88 80
    hw = struct.unpack_from('<H', b, i)[0]
    # strh: 800x
    if (hw & 0xF000) == 0x8000:
        rt = hw & 7
        rn = (hw >> 3) & 7
        offset = 0
        # For strh immediate: offset = (imm5 << 1), shifted
        imm5 = (hw >> 6) & 0x1F
        if imm5 * 2 == 0x48:
            print(f"  strh r{rt}, [r{rn}, #0x48] at BIN+0x{i:05X}")
