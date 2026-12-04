import sys, io, zlib
sys.path.insert(0, r'PROJECT_ROOT/')
from fwtool.sony import fdat

plain = open(r'PROJECT_ROOT/F051_明文FDAT_UDTRFIRM.bin', 'rb').read()
buf = io.BytesIO(plain)
ff = fdat.readFdat(buf)
ff.fs.seek(0)
cramfs = ff.fs.read()

# Extract all streams
streams = []
off = 0
while off < len(cramfs):
    if cramfs[off] == 0x78 and off + 1 < len(cramfs):
        try:
            d = zlib.decompressobj()
            data = d.decompress(cramfs[off:])
            if len(data) > 10:
                streams.append((off, data))
        except:
            pass
    off += 1

# Find all printable strings in each stream
import re
for i, (offset, data) in enumerate(streams):
    try:
        text = data.decode('ascii', errors='replace')
        # Find all strings >= 4 chars
        strs = re.findall(r'[\x20-\x7e]{4,}', text)
        interesting = [s for s in strs if any(k in s.lower() for k in 
            ['version', 'chksum', 'writ', 'acccy', 'accsy', 'firm', 'update', 'error', 'warning',
             'udr', 'lens', 'erase', 'flash', 'crc', 'check', 'reject', 'reject', 'guard'])]
        if interesting:
            print(f"\n=== Stream {i} @0x{offset:X} ===")
            for s in interesting:
                print(f"  {s}")
    except:
        pass
