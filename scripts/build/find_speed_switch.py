"""Find the speed state switch: what changes after ~1 second of boot?
Look at state[0x4C] check function 0x3A820 and who calls it.
Also find writes to state[0x4C] and what sets it to 3/4 (fast) vs other (slow).
"""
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

# The state structure base is at a literal. Find it.
# 0x3A820: ldr r1, [pc, #0xb4] → loads state base
# PC = 0x3A820+4 = 0x3A824, aligned = 0x3A824
# literal at 0x3A824 + 0xB4 = 0x3A8D8
lit_off = 0x3A824 + 0xB4
# Align to 4 bytes
lit_off = (lit_off + 3) & ~3
state_base = struct.unpack_from('<I', b, lit_off)[0]
print(f"State structure base: 0x{state_base:08X}")

# Search for all calls to 0x3A820 (check fast state) and 0x3A83A (reset state)
# In Thumb, BL instructions are relative. Search for the BL encoding.
print("\n=== Searching for calls to 0x3A820 ===")
target_call = 0x3A820
for i in range(0, len(b)-4, 2):
    hw = struct.unpack_from('<H', b, i)[0]
    # BL: 11110 xxxx xxxx xx (first 16 bits) then 11x xxxx xxxx xxxx
    if (hw & 0xF800) == 0xF000:
        hw2 = struct.unpack_from('<H', b, i+2)[0]
        if (hw2 & 0xD000) == 0xD000:
            off_val = ((hw & 0x3FF) << 12) | ((hw2 & 0x7FF) << 1)
            if off_val & (1 << 22): off_val |= ~0x3FFFFFF  # sign extend
            dest = i + 4 + off_val
            if dest == target_call:
                # Disasm around this call
                print(f"  Call to 0x{target_call:05X} at 0x{i:05X}")

print("\n=== Searching for calls to 0x3A83A ===")
target_call = 0x3A83A
for i in range(0, len(b)-4, 2):
    hw = struct.unpack_from('<H', b, i)[0]
    if (hw & 0xF800) == 0xF000:
        hw2 = struct.unpack_from('<H', b, i+2)[0]
        if (hw2 & 0xD000) == 0xD000:
            off_val = ((hw & 0x3FF) << 12) | ((hw2 & 0x7FF) << 1)
            if off_val & (1 << 22): off_val |= ~0x3FFFFFF
            dest = i + 4 + off_val
            if dest == target_call:
                print(f"  Call to 0x{target_call:05X} at 0x{i:05X}")

# Also search for writes to [state_base + 0x4C]
# The state base is loaded via ldr rX, [pc, #imm]. 
# Let's find all literal loads of state_base
print(f"\n=== Searching for references to state base 0x{state_base:08X} ===")
target_bytes = struct.pack('<I', state_base)
pos = 0
while True:
    pos = b.find(target_bytes, pos)
    if pos == -1: break
    print(f"  State base literal at file offset 0x{pos:05X}")
    pos += 1
