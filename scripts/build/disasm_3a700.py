"""Read speed base literal and trace what reads it"""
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

# Read literal at 0x3A8D8 (speed base for fast path)
base1 = struct.unpack_from('<I', b, 0x3A8D8)[0]
print(f"Speed base literal (fast path) at 0x3A8D8: 0x{base1:08X}")

# Read literal at 0x3A8D4 (speed base for slow path)
# ldr r2, [pc, #4] at 0x3A8D0
# PC = (0x3A8D0+4)&~3 = 0x3A8D4
base2 = struct.unpack_from('<I', b, 0x3A8D4)[0]
print(f"Speed base literal (slow path) at 0x3A8D4: 0x{base2:08X}")

# Now look at the iris move function 0x3A7D0 more carefully
# What does it write to the command buffer?
md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
print("\n=== Full iris move 0x3A7CC-0x3A844 ===")
for i in md.disasm(b[0x3A7CC:0x3A844], 0x3A7CC):
    print(f"  0x{i.address:05X}: {i.bytes.hex(' '):24s} {i.mnemonic} {i.op_str}")
