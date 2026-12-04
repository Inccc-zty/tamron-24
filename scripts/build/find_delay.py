"""Analyze the iris step function and find actual speed/delay constants"""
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

# Decode the BL at 0x3A466: bytes f4 f7 a4 f8
# BL encoding: 1111 0S imm10 11 J1 imm11
hw1 = struct.unpack_from('<H', b, 0x3A466)[0]  # f4 f7 -> 0xF7F4
hw2 = struct.unpack_from('<H', b, 0x3A468)[0]  # a4 f8 -> 0xF8A4

S = (hw1 >> 10) & 1
imm10 = hw1 & 0x3FF
J1 = (hw2 >> 13) & 1
J2 = (hw2 >> 14) & 1
imm11 = hw2 & 0x7FF
I1 = (~J1 ^ S) & 1
I2 = (~J2 ^ S) & 1

offset = (S << 24) | (I2 << 23) | (I1 << 22) | (imm10 << 12) | (imm11 << 1)
if offset & (1 << 24):
    offset |= ~0x1FFFFFF  # sign extend

target = 0x3A466 + 4 + offset  # PC = current + 4
print(f"BL at 0x3A466 -> target 0x{target:05X}")

# Dump the target function
print(f"\n=== Step function at 0x{target:05X} ===")
for addr in range(target, target + 128, 16):
    hexpart = ' '.join(f'{b[addr+i]:02x}' for i in range(16))
    print(f"  0x{addr:05X}: {hexpart}")

# Also decode the BL at 0x3A488: f4 f7 90 f8
hw1 = struct.unpack_from('<H', b, 0x3A488)[0]
hw2 = struct.unpack_from('<H', b, 0x3A48A)[0]
S = (hw1 >> 10) & 1
imm10 = hw1 & 0x3FF
J1 = (hw2 >> 13) & 1
J2 = (hw2 >> 14) & 1
imm11 = hw2 & 0x7FF
I1 = (~J1 ^ S) & 1
I2 = (~J2 ^ S) & 1
offset = (S << 24) | (I2 << 23) | (I1 << 22) | (imm10 << 12) | (imm11 << 1)
if offset & (1 << 24):
    offset |= ~0x1FFFFFF
target2 = 0x3A488 + 4 + offset
print(f"\nBL at 0x3A488 -> target 0x{target2:05X}")

# Decode BL at 0x3A494: f4 f7 89 f8
hw1 = struct.unpack_from('<H', b, 0x3A494)[0]
hw2 = struct.unpack_from('<H', b, 0x3A496)[0]
S = (hw1 >> 10) & 1
imm10 = hw1 & 0x3FF
J1 = (hw2 >> 13) & 1
J2 = (hw2 >> 14) & 1
imm11 = hw2 & 0x7FF
I1 = (~J1 ^ S) & 1
I2 = (~J2 ^ S) & 1
offset = (S << 24) | (I2 << 23) | (I1 << 22) | (imm10 << 12) | (imm11 << 1)
if offset & (1 << 24):
    offset |= ~0x1FFFFFF
target3 = 0x3A494 + 4 + offset
print(f"BL at 0x3A494 -> target 0x{target3:05X}")

# Look for delay loops: subs rN, #imm followed by bne
# Pattern: 38 xx (subs r0,#imm), 2x d? (bne)
print("\n=== Searching for delay loops (subs+bne) in 0x30000-0x50000 ===")
for addr in range(0x30000, 0x50000, 2):
    hw = struct.unpack_from('<H', b, addr)[0]
    # subs rN, #imm: 0x3800 + rN*8 + imm
    if 0x3800 <= hw <= 0x3F80:
        reg = (hw >> 8) & 7
        imm = hw & 0xFF
        # Next instruction should be bne (0xD1xx) or branch
        next_hw = struct.unpack_from('<H', b, addr+2)[0]
        if 0xD100 <= next_hw <= 0xD1FF:  # bne
            off_val = next_hw & 0xFF
            if off_val > 0x80: off_val -= 0x100
            target_addr = addr + 4 + off_val * 2
            if target_addr <= addr:  # backward branch = loop
                print(f"  0x{addr:05X}: subs r{reg}, #{imm} ; bne 0x{target_addr:05X} (delay ~{imm} iterations)")
