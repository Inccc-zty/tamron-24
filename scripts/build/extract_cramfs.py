"""Extract cramfs and read the update scripts"""
import struct, os
from Crypto.Cipher import AES

KEY = bytes.fromhex('E3B0C44298FC1C149AFBF4C8996FB924')
SRC = r'PROJECT_ROOT/FirmwareData_user_AF051SF_LENS_B0202_M0301.dat'
OUT = r'PROJECT_ROOT/修正版_v40_CRC修复\cramfs_extracted'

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

# cramfs is at 0x200, size 126976 (0x1F000)
cramfs = bytes(plain[0x200:0x200+126976])

# cramfs little-endian, superblock at start
# magic=0x28cd3d45, size at offset 4 (u32 LE)
magic = struct.unpack_from('<I', cramfs, 0)[0]
size = struct.unpack_from('<I', cramfs, 4)[0]
print(f"Cramfs magic: 0x{magic:08X}, size: {size}")

# Save raw cramfs image
os.makedirs(OUT, exist_ok=True)
open(os.path.join(OUT, 'cramfs.img'), 'wb').write(cramfs)
print(f"Saved cramfs.img ({len(cramfs)} bytes)")

# Try to extract strings from scripts
# cramfs files are compressed (zlib by default)
# Let's search for script content directly in the cramfs
import re

# Find all shell script-like content
for name in [b'startupdate.sh', b'chkfirm.sh', b'filecheck.sh', b'us_crc32sum.sh', b'body_common.sh', b'endupdate.shm', b'loader_writer.sh']:
    idx = cramfs.find(name)
    if idx >= 0:
        print(f"\n=== Found {name.decode()} at cramfs+0x{idx:X} ===")

# Extract readable strings from cramfs
print("\n=== Readable strings from cramfs (relevant to update/verify/version) ===")
strings = re.findall(rb'[\x20-\x7e]{15,}', cramfs)
for s in strings:
    sl = s.lower()
    if any(k in sl for k in [b'ver', b'crc', b'check', b'firm', b'update', b'write', b'accsy', b'sum', b'0301', b'chk', b'sign', b'hash', b'md5', b'sha']):
        print(f"  {s.decode('latin1')[:200]}")
