# -*- coding: utf-8 -*-
import zlib

def parse_chunks(d):
    chunks = []
    o = 8
    while o + 8 <= len(d):
        L = int.from_bytes(d[o:o+4], 'big')
        c = d[o+4:o+8]
        chunks.append((c, o, L))
        o += 8 + L
    return chunks

paths = [
    r"更新固件_v6.02_文件名实验\FirmwareData_user_AF051SF_LENS_B0202_M0601.dat",
]
for p in paths:
    with open(p, 'rb') as f:
        d = f.read()
    for c, o, L in parse_chunks(d):
        if c == b'DEND':
            stored = int.from_bytes(d[o+8:o+12], 'big')
            calc = zlib.crc32(d[:o]) & 0xFFFFFFFF
            ok = "YES" if stored == calc else "NO"
            print("M0601 DEND @0x%06x: stored=0x%08x crc32=0x%08x match=%s" % (o, stored, calc, ok))
