"""Extract config.xml and other config files from cramfs"""
import struct, zlib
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

# cramfs at 0x200, size 126976
cramfs = bytes(plain[0x200:0x200+126976])

# Search for XML content
import re
# Find all readable XML-like strings
for m in re.finditer(rb'<\?xml[^>]*>.*?</[^>]+>', cramfs, re.DOTALL):
    print("=== XML found ===")
    print(m.group().decode('latin1')[:2000])
    print()

# Find config.xml content
idx = cramfs.find(b'config.xml')
if idx >= 0:
    print(f"config.xml name at cramfs+0x{idx:X}")

# Search for any file with "conf" or "xml" or "version"
for pat in [b'<config', b'<version', b'mount.conf', b'partinf', b'sub.conf', b'body_version']:
    idx = cramfs.find(pat)
    if idx >= 0:
        print(f"\n'{pat.decode()}' at cramfs+0x{idx:X}:")
        print(f"  {cramfs[idx:idx+500]}")

# Also look at the cramfs directory structure more carefully
# cramfs inode structure: little-endian
# offset 0: magic (0x28cd3d45)
# offset 4: size (u32)
# offset 8: CRC (u32)
# offset 12: edition (u32)
# offset 16: blocks (u32)
# offset 20: files (u32)
# offset 24: flags (u32)
# offset 28: future (u32)
magic = struct.unpack_from('<I', cramfs, 0)[0]
size = struct.unpack_from('<I', cramfs, 4)[0]
crc = struct.unpack_from('<I', cramfs, 8)[0]
edition = struct.unpack_from('<I', cramfs, 12)[0]
blocks = struct.unpack_from('<I', cramfs, 16)[0]
files = struct.unpack_from('<I', cramfs, 20)[0]
flags = struct.unpack_from('<I', cramfs, 24)[0]
print(f"\n=== Cramfs superblock ===")
print(f"  Magic: 0x{magic:08X}")
print(f"  Size: {size}")
print(f"  CRC: 0x{crc:08X}")
print(f"  Edition: {edition}")
print(f"  Blocks: {blocks}")
print(f"  Files: {files}")
print(f"  Flags: 0x{flags:08X}")
print(f"  (flags & 0x1 = {flags & 1} - {['NOT compressed','zlib compressed'][flags & 1]})")

# Verify cramfs CRC
computed_crc = zlib.crc32(cramfs[32:]) & 0xFFFFFFFF
print(f"  Computed CRC (from offset 32): 0x{computed_crc:08X}")
