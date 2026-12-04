import sys, io, zlib
sys.path.insert(0, r'PROJECT_ROOT/')
from fwtool.sony import fdat

# Read plain FDAT and get cramfs
plain = open(r'PROJECT_ROOT/F051_明文FDAT_UDTRFIRM.bin', 'rb').read()
buf = io.BytesIO(plain)
ff = fdat.readFdat(buf)

# cramfs is the first filesystem
ff.fs.seek(0)
cramfs = ff.fs.read()
print(f"cramfs size: {len(cramfs)}")

# Extract all zlib streams and find ones containing "version" or "invalid"
import struct
streams = []
off = 0
while off < len(cramfs):
    # Find zlib header 0x78
    if cramfs[off] == 0x78 and off + 1 < len(cramfs):
        try:
            d = zlib.decompressobj()
            data = d.decompress(cramfs[off:])
            if len(data) > 10:
                streams.append((off, data))
        except:
            pass
    off += 1

print(f"Found {len(streams)} zlib streams")

# Search for version-related strings
for i, (offset, data) in enumerate(streams):
    try:
        text = data.decode('ascii', errors='replace')
        if 'invalid version' in text.lower() or 'version' in text.lower() and 'warning' in text.lower():
            print(f"\n=== Stream {i} @0x{offset:X} ({len(data)} bytes) ===")
            # Print surrounding context
            idx = text.lower().find('invalid version')
            if idx >= 0:
                start = max(0, idx - 200)
                end = min(len(text), idx + 200)
                print(text[start:end])
    except:
        pass
