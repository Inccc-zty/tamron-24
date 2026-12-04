"""Comprehensive search for ALL version-related data in the plaintext"""
import struct, re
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

print(f"Plaintext: {len(plain)} bytes")
print()

# 1. All occurrences of "0301" (ASCII)
print("=== All '0301' ASCII occurrences ===")
for m in re.finditer(rb'0301', bytes(plain)):
    s = m.start()
    ctx = bytes(plain[max(0,s-16):s+20])
    print(f"  0x{s:05X}: {ctx}")

# 2. All occurrences of 0x0301 as 16-bit LE
print("\n=== All 0x0301 as 16-bit LE (u16) ===")
for i in range(0, len(plain)-1, 1):
    if plain[i] == 0x01 and plain[i+1] == 0x03:
        ctx = bytes(plain[max(0,i-8):i+12])
        print(f"  0x{i:05X}: {ctx.hex(' ')}")

# 3. Look at the cramfs (0x200 to 0x1F200)
print("\n=== Cramfs content listing ===")
# Try to list cramfs files
cramfs_data = bytes(plain[0x200:0x1F200])
# cramfs magic is 0x28cd3d45 little-endian
print(f"  Cramfs magic: {cramfs_data[:4].hex()}")
# Look for filenames in cramfs
for m in re.finditer(rb'[a-zA-Z0-9_]{4,40}\.[a-z]{2,4}', cramfs_data):
    print(f"  file: {m.group()}")

# 4. Look at the tar listing (0x1F200 to end)
print("\n=== Tar contents ===")
tar_data = bytes(plain[0x1F200:])
for m in re.finditer(rb'[a-zA-Z0-9_/\.]+\0', tar_data):
    name = m.group().rstrip(b'\0')
    if len(name) > 3:
        print(f"  {name}")

# 5. Check UDTRFIRM header fields
print("\n=== UDTRFIRM header ===")
print(f"  Magic: {bytes(plain[0:8])}")
print(f"  CRC32: 0x{struct.unpack_from('<I', plain, 8)[0]:08X}")
print(f"  Version string: {bytes(plain[12:16])}")
print(f"  Version bytes at +0x20: {bytes(plain[0x20:0x28]).hex(' ')}")
print(f"  Model ID: 0x{struct.unpack_from('<I', plain, 0x24)[0]:08X}")
