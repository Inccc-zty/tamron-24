"""Find ALL version byte patterns in the BIN (not just ASCII "0301")"""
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

bin_start = 0x1F600
bin_data = bytes(plain[bin_start:bin_start+391168])

# The UDTRFIRM header version is: minor=0x01, major=0x03 at plaintext+0x20
# Look for the pattern: 01 03 followed by model ID bytes (34 c1 a0 00 or 00 a0 34 c1)
# From earlier scan: at 0x6D20B we have "01 03 70 01 00 01 03 00 a0 34 c1 00"

print("=== Searching for version+model pattern in BIN ===")
# Model ID in UDTRFIRM header: 0x00A0C134 (bytes: 34 c1 a0 00 LE)
# In the BIN data we saw: 00 a0 34 c1 (different endianness?)
target_model_le = bytes([0x34, 0xC1, 0xA0, 0x00])  # 0x00A0C134 LE
target_model_be = bytes([0x00, 0xA0, 0xC1, 0x34])  # 0x00A0C134 BE

for model_bytes, endian in [(target_model_le, 'LE'), (target_model_be, 'BE')]:
    idx = 0
    while True:
        idx = bin_data.find(model_bytes, idx)
        if idx < 0:
            break
        # Show surrounding context
        ctx = bin_data[max(0,idx-16):idx+20]
        print(f"  Model ID ({endian}) at BIN+0x{idx:06X} (plaintext 0x{bin_start+idx:05X}):")
        print(f"    {ctx.hex(' ')}")
        print(f"    ASCII: {''.join(chr(b) if 32<=b<127 else '.' for b in ctx)}")
        # Check if version bytes (01 03) appear just before
        for vi in range(idx-8, idx):
            if vi >= 0 and bin_data[vi] == 0x01 and bin_data[vi+1] == 0x03:
                print(f"    >>> Version 01 03 at BIN+0x{vi:06X}!")
        idx += 1

# Also look for the pattern from 0x6D205 area
print("\n=== Detailed view at BIN+0x4DC05 area ===")
for offset in range(0x4DBF0, 0x4DC30, 16):
    hexpart = ' '.join(f'{b:02x}' for b in bin_data[offset:offset+16])
    asc = ''.join(chr(b) if 32<=b<127 else '.' for b in bin_data[offset:offset+16])
    print(f"  BIN+0x{offset:06X}: {hexpart}  {asc}")

# Also look for "0301" as binary 0x0103 (u16 LE) near model ID
print("\n=== All 0x0103 (u16 LE) near model references ===")
for i in range(len(bin_data)-20):
    if bin_data[i] == 0x01 and bin_data[i+1] == 0x03:
        # Check if model ID appears within 20 bytes
        window = bin_data[i:i+20]
        if target_model_le in window or target_model_be in window:
            print(f"  BIN+0x{i:06X}: {window.hex(' ')}")
