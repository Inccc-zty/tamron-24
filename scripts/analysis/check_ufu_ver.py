#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""检查 UFU 所有 chunk 的版本字段, 对比官方原版 vs 修改版"""
import struct, os

def parse_ufu(path):
    data = open(path, "rb").read()
    chunks = {}
    off = 8
    while off < len(data):
        L = struct.unpack_from(">I", data, off)[0]
        c = data[off+4:off+8]
        d = data[off+8:off+8+L]
        chunks[c] = d
        off += 8 + L
    return chunks

# 官方原版
orig = parse_ufu(r"PROJECT_ROOT/FirmwareData_user_AF051SF_LENS_B0202_M0301.dat")
# 修改版
mod = parse_ufu(r"PROJECT_ROOT/更新固件_Ver04_光圈提速\更新程序\Update_F051_24_Ver03\FirmwareData_user_AF051SF_LENS_B0202_M0301.dat")

for cid in [b"DATV", b"PROV", b"UDID", b"DEND"]:
    o = orig.get(cid, b"")
    m = mod.get(cid, b"")
    print(f"=== {cid.decode()} ===")
    print(f"  原版: {o.hex(' ')}")
    print(f"  修改: {m.hex(' ')}")
    print(f"  一致: {o == m}")
    print()

# UDID 详细解析
print("=== UDID 解析 ===")
udid = orig[b"UDID"]
print(f"长度: {len(udid)}")
print(f"hex: {udid.hex(' ')}")
# 尝试按字段解析
for i in range(0, len(udid), 4):
    chunk = udid[i:i+4]
    print(f"  @{i:3d}: {chunk.hex(' ')} = {struct.unpack('>I', chunk)[0] if len(chunk)==4 else ''}")
