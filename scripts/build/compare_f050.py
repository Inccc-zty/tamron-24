"""Extract F050 DAT directly from local file header"""
import struct, zlib, os
from Crypto.Cipher import AES

BASE = r'PROJECT_ROOT/其他镜头固件'
exe_path = os.path.join(BASE, 'Update_F050_20_Ver03.exe')
data = open(exe_path, 'rb').read()

# Local file header at 0x3C09A
lfh = 0x3C09A
assert data[lfh:lfh+4] == b'PK\x03\x04'
method = struct.unpack_from('<H', data, lfh+8)[0]
comp_size = struct.unpack_from('<I', data, lfh+18)[0]
fname_len = struct.unpack_from('<H', data, lfh+26)[0]
extra_len = struct.unpack_from('<H', data, lfh+28)[0]
data_start = lfh + 30 + fname_len + extra_len
print(f"Method: {method}, comp_size: {comp_size}, data at: 0x{data_start:X}")

comp_data = data[data_start:data_start+comp_size]
dat_data = zlib.decompress(comp_data, -15)  # raw deflate
print(f"Decompressed: {len(dat_data)} bytes")

outpath = os.path.join(BASE, 'F050_firmware.dat')
open(outpath, 'wb').write(dat_data)
print(f"Saved: {outpath}")

# Now decrypt F050
KEY = bytes.fromhex('E3B0C44298FC1C149AFBF4C8996FB924')
d = open(outpath, 'rb').read()

# Parse UFU
off = 8
chunks = {}
while off + 8 <= len(d):
    ln = struct.unpack_from('>I', d, off)[0]
    cc = d[off+4:off+8].decode('latin1')
    chunks[cc] = d[off+8:off+8+ln]
    off += 8 + ln
    if cc == 'DEND': break

print(f"Chunks: {list(chunks.keys())}")

fdat = chunks['FDAT']
plain = bytearray()
for i in range(0, len(fdat), 1024):
    dec = AES.new(KEY, AES.MODE_ECB).decrypt(fdat[i:i+1024])
    size = struct.unpack_from('<H', dec, 2)[0] & 0x7FFF
    plain += dec[4:4+size]

print(f"Decrypted plaintext: {len(plain)} bytes")
print(f"Magic: {plain[:8]}")

# Save decrypted
bin_start = 0x1F600
f051_bin = open(r'PROJECT_ROOT/F051_24mm_固件明文镜像_STM32.bin', 'rb').read()
f050_bin = bytes(plain[bin_start:bin_start+len(f051_bin)])

out_bin = os.path.join(BASE, 'F050_20mm_STM32.bin')
open(out_bin, 'wb').write(f050_bin)
print(f"F050 BIN: {len(f050_bin)} bytes -> {out_bin}")

# Compare with F051
print(f"\n=== Comparison F051(24mm) vs F050(20mm) ===")
print(f"F051 BIN size: {len(f051_bin)}")
print(f"F050 BIN size: {len(f050_bin)}")

# Find differences
diffs = []
for i in range(min(len(f051_bin), len(f050_bin))):
    if f051_bin[i] != f050_bin[i]:
        diffs.append(i)

print(f"Total different bytes: {len(diffs)}")
# Group consecutive differences
groups = []
if diffs:
    start = diffs[0]
    prev = diffs[0]
    for d_pos in diffs[1:]:
        if d_pos > prev + 8:
            groups.append((start, prev))
            start = d_pos
        prev = d_pos
    groups.append((start, prev))

print(f"Difference regions: {len(groups)}")
for s, e in groups[:30]:
    f051_bytes = f051_bin[s:e+1].hex(' ')
    f050_bytes = f050_bin[s:e+1].hex(' ')
    print(f"  0x{s:05X}-0x{e:05X}: F051=[{f051_bytes}] F050=[{f050_bytes}]")
