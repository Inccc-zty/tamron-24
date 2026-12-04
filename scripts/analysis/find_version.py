#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""排查更新软件读的版本号到底在哪"""
import zipfile, io, struct, os, sys
sys.path.insert(0, r"PROJECT_ROOT/")
from fwtool.sony import fdat

WORK = r"PROJECT_ROOT/更新固件_Ver04_光圈提速\更新程序\Update_F051_24_Ver03"

# 1. 看 FDAT 版本
dat = open(os.path.join(WORK, "FirmwareData_user_AF051SF_LENS_B0202_M0301.dat"),"rb").read()
chunks = {}
off = 8
while off < len(dat):
    L = struct.unpack_from(">I", dat, off)[0]
    c = dat[off+4:off+8]
    d = dat[off+8:off+8+L]
    chunks[c] = d
    off += 8 + L
print("UFU chunks:")
for c, d in chunks.items():
    print(f"  {c}: {len(d)}B")

# 解密 FDAT
_, dec = fdat.decryptFdat(io.BytesIO(chunks[b"FDAT"]))
dec_data = dec.read()
ff = fdat.readFdat(io.BytesIO(dec_data))
print(f"\nFDAT 版本: {ff.version}")
print(f"FDAT model: {ff.model}")
print(f"FDAT region: {ff.region}")

# 2. SuppData_File.dat
supp = open(os.path.join(WORK, "SuppData_File.dat"),"rb").read()
print(f"\nSuppData_File.dat ({len(supp)}B):")
print(supp.hex(' '))
print(supp.decode('utf-8', errors='replace'))

# 3. ProductList.ini
pl = open(os.path.join(WORK, "ProductList.ini"),"rb").read()
print(f"\nProductList.ini: {pl.decode('utf-8',errors='replace')}")

# 4. ModelName.ini
mn = open(os.path.join(WORK, "ModelName.ini"),"rb").read()
print(f"ModelName.ini: {mn.decode('utf-8',errors='replace')}")
