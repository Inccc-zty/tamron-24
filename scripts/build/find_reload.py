"""Search for SysTick RVR write and common reload values"""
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

# The literal 0xE000E014 is at 0x2E77C
# Find code that loads this literal
# ldr.w rX, [pc, #imm] where target = 0x2E77C
# In Thumb-2, encoding: 9F F8 xx XX where xx is imm8*4

# Search for all 32-bit values that look like reload values
# Common SysTick reload: 72000=0x11700, 36000=0x8C20, 8000=0x1F40, etc.
# But STM32F303 in a lens might run at different clock

# Let's find code near the literal table
# The literals are at 0x2E77C: 0xE000E014, 0x2E780: 0xE000E018, 0x2E784: 0xE000E010
# These are in a data pool. Code that references them:
# For 0x2E77C: ldr rX, [pc, #imm] where ((addr+4)&~3)+imm = 0x2E77C

print("=== Searching for instructions referencing SysTick literals ===")
for addr in range(0x2D000, 0x2F000, 2):
    # Check 32-bit Thumb-2 ldr.w
    if addr + 4 <= len(b):
        hw1 = struct.unpack_from('<H', b, addr)[0]
        hw2 = struct.unpack_from('<H', b, addr+2)[0]
        # ldr.w encoding: 1111 1000 U 1011 1111 | imm8 Rd
        # = 9F F8 with U=1 (positive offset)
        if (hw1 & 0xFF7F) == 0x9F8F:  # ldr.w Rd, [pc, #imm8*4]
            rd = hw2 & 0x7
            imm8 = (hw2 >> 8) & 0xFF
            target = ((addr + 4) & ~3) + imm8 * 4
            if target in [0x2E77C, 0x2E780, 0x2E784]:
                print(f"  0x{addr:05X}: l.w r{rd}, [pc, #{imm8*4}] -> 0x{target:05X}")

# Also search for common reload values as 32-bit literals
print("\n=== Common reload values in binary ===")
common_values = [72000, 36000, 8000, 4000, 7200, 1000, 5000, 6000, 10000,
                 0x11700, 0x8C20, 0x1F40, 0x1B58, 0x2710]
for val in common_values:
    for i in range(0, len(b)-4, 2):
        if struct.unpack_from('<I', b, i)[0] == val:
            print(f"  0x{i:05X}: {val} (0x{val:X})")
