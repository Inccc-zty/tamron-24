"""Disassemble around 0x33350 where SysTick reload 72000 is"""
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

print("=== Around 0x33340-0x333A0 ===")
for i in md.disasm(b[0x33340:0x333A0], 0x33340):
    print(f"  0x{i.address:05X}: {i.bytes.hex(' '):24s} {i.mnemonic} {i.op_str}")

# Read the 72000 value
val = struct.unpack_from('<I', b, 0x33370)[0]
print(f"\nValue at 0x33370: {val} (0x{val:X})")

# Also check what's at 0x33368 (we saw literal 0x20008530 earlier)
val2 = struct.unpack_from('<I', b, 0x33368)[0]
print(f"Value at 0x33368: 0x{val2:08X}")
val3 = struct.unpack_from('<I', b, 0x33374)[0]
print(f"Value at 0x33374: 0x{val3:08X}")
