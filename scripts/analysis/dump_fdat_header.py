#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""dump FDAT 头原始字节, 看版本到底怎么存的"""
import struct, sys, io
sys.path.insert(0, r"PROJECT_ROOT/")
from fwtool.sony import fdat

dat = open(r"PROJECT_ROOT/更新固件_Ver04_光圈提速\更新程序\Update_F051_24_Ver03\FirmwareData_user_AF051SF_LENS_B0202_M0301.dat","rb").read()

# 解析 UFU
chunks = {}
off = 8
while off < len(dat):
    L = struct.unpack_from(">I", dat, off)[0]
    c = dat[off+4:off+8]
    d = dat[off+8:off+8+L]
    chunks[c] = d
    off += 8 + L

# 解密 FDAT
_, dec = fdat.decryptFdat(io.BytesIO(chunks[b"FDAT"]))
dec_data = dec.read()

print(f"解密后 FDAT 大小: {len(dec_data)}B")
print(f"\n前 128 字节:")
for i in range(0, 128, 16):
    hexstr = ' '.join(f'{b:02x}' for b in dec_data[i:i+16])
    asc = ''.join(chr(b) if 32<=b<127 else '.' for b in dec_data[i:i+16])
    print(f"  {i:04x}: {hexstr}  {asc}")

# 对比原版
_, dec_orig = fdat.decryptFdat(io.BytesIO(open(r"PROJECT_ROOT/FirmwareData_user_AF051SF_LENS_B0202_M0301.dat","rb").read()))
# 原版 UFU chunks
orig_dat = open(r"PROJECT_ROOT/FirmwareData_user_AF051SF_LENS_B0202_M0301.dat","rb").read()
orig_chunks = {}
off = 8
while off < len(orig_dat):
    L = struct.unpack_from(">I", orig_dat, off)[0]
    c = orig_dat[off+4:off+8]
    d = orig_dat[off+8:off+8+L]
    orig_chunks[c] = d
    off += 8 + L
_, dec_orig = fdat.decryptFdat(io.BytesIO(orig_chunks[b"FDAT"]))
orig_data = dec_orig.read()

print(f"\n=== 对比原版 vs 修改版 FDAT 头 (前 128B) ===")
for i in range(128):
    if orig_data[i] != dec_data[i]:
        print(f"  @0x{i:04x}: 原版={orig_data[i]:02x} 修改={dec_data[i]:02x}")
