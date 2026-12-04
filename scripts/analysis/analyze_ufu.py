import struct, zlib, sys, io
sys.path.insert(0, r'PROJECT_ROOT/')
from fwtool.sony import fdat

def parse_ufu(path):
    data = open(path, 'rb').read()
    print(f'\n=== {path} ({len(data)} bytes) ===')
    print(f'Magic: {data[:8]}')
    off = 8
    chunks = {}
    while off < len(data):
        L = struct.unpack_from('>I', data, off)[0]
        cid = data[off+4:off+8]
        cdata = data[off+8:off+8+L]
        chunks[cid] = cdata
        print(f'  Chunk {cid}: offset=0x{off:X}, length={L}, data_len={len(cdata)}')
        off += 8 + L
    print(f'  Total chunks: {len(chunks)}')
    return chunks

# Original
orig = parse_ufu(r'PROJECT_ROOT/FirmwareData_user_AF051SF_LENS_B0202_M0301.dat')

# Our modified
import os
mod_path = r'PROJECT_ROOT/更新固件_Ver04_光圈提速\FirmwareData_Ver04.dat'
if os.path.exists(mod_path):
    mod = parse_ufu(mod_path)

# Compare FDAT chunks
print('\n=== Comparing FDAT chunks ===')
orig_fdat = orig[b'FDAT']
if os.path.exists(mod_path):
    mod_fdat = mod[b'FDAT']
    print(f'Original FDAT: {len(orig_fdat)} bytes')
    print(f'Modified FDAT: {len(mod_fdat)} bytes')
    print(f'Same length: {len(orig_fdat) == len(mod_fdat)}')

    # Find differences
    diffs = []
    for i in range(min(len(orig_fdat), len(mod_fdat))):
        if orig_fdat[i] != mod_fdat[i]:
            diffs.append(i)
    print(f'Number of different bytes in encrypted FDAT: {len(diffs)}')
    if len(diffs) < 50:
        for d in diffs:
            print(f'  0x{d:X}: {orig_fdat[d]:02X} -> {mod_fdat[d]:02X}')
    else:
        print(f'First 20 diffs:')
        for d in diffs[:20]:
            print(f'  0x{d:X}: {orig_fdat[d]:02X} -> {mod_fdat[d]:02X}')
        print(f'Last 20 diffs:')
        for d in diffs[-20:]:
            print(f'  0x{d:X}: {orig_fdat[d]:02X} -> {mod_fdat[d]:02X}')

# DEND chunk comparison
print('\n=== DEND chunks ===')
orig_dend = orig[b'DEND']
print(f'Original DEND: {orig_dend.hex()}')
if os.path.exists(mod_path):
    mod_dend = mod[b'DEND']
    print(f'Modified DEND: {mod_dend.hex()}')
    # DEND is CRC32 of all previous chunks?
    print(f'DEND length: {len(orig_dend)}')
