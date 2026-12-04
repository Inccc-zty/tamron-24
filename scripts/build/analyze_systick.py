"""Find SysTick configuration and USART2 TX"""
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

# SysTick registers:
# CSR: 0xE000E010
# RVR: 0xE000E014 (reload value)
# CVR: 0xE000E018

# Search for writes to 0xE000E014 (SysTick RVR)
print("=== Searching for SysTick RVR (0xE000E014) references ===")
for i in range(len(b)-4):
    val = struct.unpack_from('<I', b, i)[0]
    if val == 0xE000E014:
        print(f"  BIN+0x{i:05X}: literal 0xE000E014")

# Search for 0xE000E010 (CSR)
print("\n=== SysTick CSR (0xE000E010) references ===")
for i in range(len(b)-4):
    val = struct.unpack_from('<I', b, i)[0]
    if val == 0xE000E010:
        print(f"  BIN+0x{i:05X}: literal 0xE000E010")

# Search for USART2 TDR (0x40004428)
print("\n=== USART2 TDR (0x40004428) references ===")
for i in range(len(b)-4):
    val = struct.unpack_from('<I', b, i)[0]
    if val == 0x40004428:
        print(f"  BIN+0x{i:05X}: literal 0x40004428")

# Also search for 0xE000E018 (CVR)
print("\n=== SysTick CVR (0xE000E018) references ===")
for i in range(len(b)-4):
    val = struct.unpack_from('<I', b, i)[0]
    if val == 0xE000E018:
        print(f"  BIN+0x{i:05X}: literal 0xE000E018")
