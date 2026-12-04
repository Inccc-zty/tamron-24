"""Find all callers of 0x3AB00 (dynamic speed iris move).
Also find the function pointer table at 0x2E046's literal."""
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

# Find all BL to 0x3AB00
print("=== Callers of 0x3AB00 ===")
for i in range(0, len(b)-4, 2):
    hw = struct.unpack_from('<H', b, i)[0]
    if (hw & 0xF800) == 0xF000:
        hw2 = struct.unpack_from('<H', b, i+2)[0]
        if (hw2 & 0xD000) == 0xD000:
            s = (hw >> 10) & 1
            imm10 = hw & 0x3FF
            j1 = (hw2 >> 13) & 1
            j2 = (hw2 >> 11) & 1
            imm11 = hw2 & 0x7FF
            i1 = (~j1 ^ s) & 1
            i2 = (~j2 ^ s) & 1
            offset = (i1 << 22) | (i2 << 21) | (imm10 << 12) | (imm11 << 1)
            if s: offset -= (1 << 23)
            target = (i + 4 + offset) & 0xFFFFFFFF
            if target == 0x3AB00:
                print(f"\n  Called from 0x{i:05X}:")
                for ins in md.disasm(b[max(0,i-12):i+4], max(0,i-12)):
                    m = " <-- CALL" if ins.address == i else ""
                    print(f"    0x{ins.address:05X}: {ins.bytes.hex(' '):20s} {ins.mnemonic} {ins.op_str}{m}")

# Also find callers of 0x36F48 (called at start of 0x3AB00)
print("\n=== Callers of 0x36F48 ===")
count = 0
for i in range(0, len(b)-4, 2):
    hw = struct.unpack_from('<H', b, i)[0]
    if (hw & 0xF800) == 0xF000:
        hw2 = struct.unpack_from('<H', b, i+2)[0]
        if (hw2 & 0xD000) == 0xD000:
            s = (hw >> 10) & 1
            imm10 = hw & 0x3FF
            j1 = (hw2 >> 13) & 1
            j2 = (hw2 >> 11) & 1
            imm11 = hw2 & 0x7FF
            i1 = (~j1 ^ s) & 1
            i2 = (~j2 ^ s) & 1
            offset = (i1 << 22) | (i2 << 21) | (imm10 << 12) | (imm11 << 1)
            if s: offset -= (1 << 23)
            target = (i + 4 + offset) & 0xFFFFFFFF
            if target == 0x36F48:
                count += 1
                print(f"  0x{i:05X}: BL 0x36F48")
print(f"  Total: {count} callers")
