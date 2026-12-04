"""Read literal values from boot sequence:
- r6 busy-wait count at 0x3BAE0
- state pointer at 0x3B796
- jump table at 0x3B7A2
Also disasm 0x3E85A (debug print) to confirm it's not motor config."""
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

# r6 at 0x3B72A: ldr.w r6, [pc, #0x3b4]
# PC = 0x3B72E, aligned = 0x3B72C, +0x3B4 = 0x3BAE0
r6_val = struct.unpack_from('<I', b, 0x3BAE0)[0]
print(f"r6 busy-wait count: {r6_val} (0x{r6_val:08X})")

# state pointer at 0x3B796: ldr r0, [pc, #0x350]
# PC = 0x3B79A, aligned = 0x3B798, +0x350 = 0x3BAE8
state_ptr = struct.unpack_from('<I', b, 0x3BAE8)[0]
print(f"State pointer: 0x{state_ptr:08X}")

# sl buffer at 0x3B6D0: ldr.w sl, [pc, #0x408]
# PC = 0x3B6D4, aligned = 0x3B6D4, +0x408 = 0x3BA DC
sl_buf = struct.unpack_from('<I', b, 0x3BADC)[0]
print(f"Iris buffer (sl): 0x{sl_buf:08X}")

# Jump table at 0x3B7A2: ldr r3, [pc, #0x348]
# PC = 0x3B7A6, aligned = 0x3B7A4, +0x348 = 0x3BAEC
jt_ptr = struct.unpack_from('<I', b, 0x3BAEC)[0]
print(f"Jump table pointer: 0x{jt_ptr:08X}")

# Read jump table entries
md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
# r0=5, so read entry [5]
jt_entry = struct.unpack_from('<I', b, jt_ptr - 0x1F600 + 5*4)[0] if jt_ptr > 0x1F600 else 0
# Actually jt_ptr is a RAM address, need to find where it's initialized
print(f"\nJump table entries (first 8):")
for i in range(8):
    val = struct.unpack_from('<I', b, 0x3BAEC + i*4)[0]
    print(f"  [{i}]: 0x{val:08X}")

# Disasm 0x3E85A briefly
print("\n=== 0x3E85A (debug print) first 20 insns ===")
for i in md.disasm(b[0x3E85A:0x3E900], 0x3E85A):
    print(f"  0x{i.address:05X}: {i.bytes.hex(' '):20s} {i.mnemonic} {i.op_str}")
    if i.mnemonic == 'bx' and 'lr' in i.op_str:
        break
