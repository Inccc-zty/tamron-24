#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""检查 tar 包里的 accsy.sum 校验清单"""
import io, sys, tarfile, zlib
sys.path.insert(0, r"PROJECT_ROOT/")
from fwtool.sony import fdat

# 从官方原版 .dat 解密
dat = open(r"PROJECT_ROOT/FirmwareData_user_AF051SF_LENS_B0202_M0301.dat","rb").read()
import struct
chunks = {}
off = 8
while off < len(dat):
    L = struct.unpack_from(">I", dat, off)[0]
    c = dat[off+4:off+8]
    d = dat[off+8:off+8+L]
    chunks[c] = d
    off += 8 + L

_, dec = fdat.decryptFdat(io.BytesIO(chunks[b"FDAT"]))
dec_data = dec.read()
ff = fdat.readFdat(io.BytesIO(dec_data))
ff.firmware.seek(0)
tin = tarfile.open(fileobj=io.BytesIO(ff.firmware.read()), mode="r:")

print("tar 包内容:")
for m in tin.getmembers():
    print(f"  {m.name}  size={m.size}  offset={m.offset_data}")
    if m.name.endswith(".sum") or m.name.endswith("ACCYFIRM.BIN"):
        f = tin.extractfile(m)
        data = f.read()
        if m.name.endswith(".sum"):
            print(f"    --- 内容 ---")
            print(data.decode("ascii", errors="replace"))
            print(f"    --- hex ---")
            print(data.hex(' '))
        else:
            crc = zlib.crc32(data) & 0xFFFFFFFF
            print(f"    CRC32 = 0x{crc:08X}")
