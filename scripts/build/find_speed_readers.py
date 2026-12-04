"""Find who reads [state+0x48] (speed value).
Also read the literal at 0x3A8BE to confirm state pointer."""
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

# Read literal at 0x3A8BE: ldr r2, [pc, #0x18]
# PC = 0x3A8C2, aligned = 0x3A8C0, +0x18 = 0x3A8D8
state_ptr = struct.unpack_from('<I', b, 0x3A8D8)[0]
print(f"State pointer for speed: 0x{state_ptr:08X}")
print(f"Speed value at: 0x{state_ptr + 0x48:08X}")

# Also read literal at 0x3A8D0: ldr r2, [pc, #4]
# PC = 0x3A8D4, aligned = 0x3A8D4, +4 = 0x3A8D8
print(f"Confirmed same state pointer: 0x{struct.unpack_from('<I', b, 0x3A8D8)[0]:08X}")

# Search for LDR instructions that read [reg, #0x48] near known state base
# The state base is 0x20006DD4. Search for ldr instructions with offset 0x48
# where the register was loaded from a known state pointer.
# Simpler: search for code that reads the speed value.
# The speed value is a 32-bit value written by str r1, [r2, #0x48]
# It would be read as ldr rX, [rY, #0x48]

print("\n=== Searching for reads of [reg+0x48] in motor code ===")
for i in range(0x30000, 0x50000, 2):
    hw = struct.unpack_from('<H', b, i)[0]
    # LDR (immediate) with offset 0x48: encoding varies
    # LDR rX, [rY, #0x48]: 0x68xx with offset
    # In Thumb, LDR imm: 0110 1XXX XXXX XXXX where offset = imm5*4
    # 0x48 = 72 = 18*4, so imm5=18=0x12
    # Format: 0110 1 [Rn:3] [Rd:3] [imm5:5]
    # = 0x6800 | (Rn<<6) | (Rd<<3) | 0x12
    if (hw & 0xF800) == 0x6800:
        imm5 = (hw >> 0) & 0x1F
        if imm5 == 0x12:  # offset 0x48
            rn = (hw >> 6) & 7
            rd = (hw >> 3) & 7
            print(f"  0x{i:05X}: ldr r{rd}, [r{rn}, #0x48]")
