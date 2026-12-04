"""Find r4 base address and who writes to [r4+0x149]"""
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

# Literal at 0x3ACD8 (r4 base in 0x3A480)
r4_base = struct.unpack_from('<I', b, 0x3ACD8)[0]
print(f"r4 base = 0x{r4_base:08X}")
flag_addr = r4_base + 0x149
print(f"Flag at [r4+0x149] = 0x{flag_addr:08X}")

# Search for this flag address in literals
print(f"\n=== Literals referencing flag area 0x{r4_base:08X} ===")
for addr in range(0, len(b)-4, 4):
    val = struct.unpack_from('<I', b, addr)[0]
    if val == r4_base:
        print(f"  BIN+0x{addr:05X}")

# Also search for nearby RAM addresses that might be the motor state
print(f"\n=== All RAM literals near 0x{flag_addr:08X} (±0x200) ===")
for addr in range(0, len(b)-4, 4):
    val = struct.unpack_from('<I', b, addr)[0]
    if abs(val - flag_addr) < 0x200 and val >= 0x20000000:
        print(f"  BIN+0x{addr:05X}: 0x{val:08X}")

# The flag byte at [r4+0x149] is written by someone.
# Since it's a signed byte that goes 0 -> nonzero -> 0, it's a motor busy flag.
# Let's find who writes to offset 0x149 from this base.
# Search for code patterns: strb reg, [rX, #0x149]
# 0x149 = 329. In Thumb, this might be encoded as strb with offset
print(f"\n=== Searching for stores to offset +0x149 ===")
from capstone import *
md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
for addr in range(0, len(b)-4, 2):
    for insn in md.disasm(b[addr:addr+4], addr):
        if insn.mnemonic == 'strb' and '#0x149' in insn.op_str:
            print(f"  0x{insn.address:05X}: {insn.bytes.hex(' '):20s} {insn.mnemonic} {insn.op_str}")
