"""Find ALL writes to speed value at 0x20006E1C (state+0x48).
Also search for what changes after boot to switch speed mode.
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

# Search for literal loads of 0x20006E1C
target = struct.pack('<I', 0x20006E1C)
pos = 0
print("=== Literal references to speed value 0x20006E1C ===")
while True:
    pos = b.find(target, pos)
    if pos == -1: break
    print(f"  At file offset 0x{pos:05X}")
    pos += 1

# Also search for the state base + 0x48 pattern
# The speed calc at 0x3A8B6 writes to [state+0x48]
# Let's disasm the speed calc and its callers more carefully
print("\n=== Speed calc 0x3A8B6 (full) ===")
for i in md.disasm(b[0x3A8B6:0x3A900], 0x3A8B6):
    print(f"  0x{i.address:05X}: {i.bytes.hex(' '):24s} {i.mnemonic} {i.op_str}")

# Now find ALL callers of 0x3A8B6
print("\n=== All callers of speed calc 0x3A8B6 ===")
for i in range(0, len(b)-4, 2):
    hw = struct.unpack_from('<H', b, i)[0]
    if (hw & 0xF800) == 0xF000:
        hw2 = struct.unpack_from('<H', b, i+2)[0]
        if (hw2 & 0xD000) == 0xD000:
            off_val = ((hw & 0x3FF) << 12) | ((hw2 & 0x7FF) << 1)
            if off_val & (1 << 22): off_val |= ~0x3FFFFFF
            dest = i + 4 + off_val
            if dest == 0x3A8B6:
                print(f"  Called at 0x{i:05X}")
                # Disasm context
                for j in md.disasm(b[max(0,i-0x20):i+0x10], max(0,i-0x20)):
                    marker = " <-- CALL" if j.address == i else ""
                    print(f"    0x{j.address:05X}: {j.bytes.hex(' '):20s} {j.mnemonic} {j.op_str}{marker}")
