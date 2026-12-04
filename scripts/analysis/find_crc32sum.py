import zlib, re

fs = open(r'PROJECT_ROOT/_cramfs.img', 'rb').read()

# Find all zlib streams and look for uc_crc32sum related stuff
streams = []
for i in range(len(fs)-2):
    if fs[i] == 0x78 and fs[i+1] in (0x9C, 0x01, 0xDA, 0x5E):
        try:
            dobj = zlib.decompressobj()
            data = dobj.decompress(fs[i:])
            if len(data) > 50:
                streams.append((i, data))
        except:
            pass

# Look for us_crc32sum.sh content
for idx, (offset, data) in enumerate(streams):
    if b'crc32sum' in data.lower() or b'crc32' in data.lower():
        print(f'=== Stream {idx} @0x{offset:X} ({len(data)}B) ===')
        # Print printable strings
        for m in re.finditer(rb'[\x20-\x7e]{4,}', data):
            s = m.group().decode('ascii')
            if any(k in s.lower() for k in ['crc', 'sum', 'check', 'verify', 'calc', 'file', 'param', 'usage', 'error', 'fail', 'pass', 'ok']):
                print(f'  0x{m.start():05X}: {s}')
        print()
