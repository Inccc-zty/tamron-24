# -*- coding: utf-8 -*-
"""验证 DEND 校验算法：FDAT 数据 CRC32 是否 = DEND 值。"""
import zlib, sys, os

def check(fname, label):
    with open(fname, 'rb') as f:
        d = f.read()
    # 找 DEND
    dend_pos = d.find(b'DEND')
    fdat_pos = d.find(b'FDAT')
    print(f"\n=== {label} ===")
    print(f"FDAT @0x{fdat_pos:06x}, DEND @0x{dend_pos:06x}")
    # FDAT 数据 = FDAT magic 之后到 DEND 前
    # 结构: 'FDAT'(4) + 数据直到 DEND
    fdat_data = d[fdat_pos+4:dend_pos]
    # DEND 结构: 'DEND'(4) + 长度(4) + 校验值(4)
    dend_val = d[dend_pos+8:dend_pos+12]
    dend_len = int.from_bytes(d[dend_pos+4:dend_pos+8], 'little')
    print(f"FDAT 数据长度: {len(fdat_data)}B (DEND length 字段={dend_len})")
    print(f"DEND 校验值(小端): 0x{dend_val.hex()}")
    # 计算各种校验
    crc32 = zlib.crc32(fdat_data)
    print(f"CRC32(FDAT数据): 0x{crc32:08x}")
    print(f"DEND 值小端解读: 0x{int.from_bytes(dend_val, 'little'):08x}")
    print(f"CRC32 匹配? {crc32 == int.from_bytes(dend_val, 'little')}")
    # 也试试 CRC32 含 magic
    fdat_with_magic = d[fdat_pos:dend_pos]
    crc32b = zlib.crc32(fdat_with_magic)
    print(f"CRC32('FDAT'+数据): 0x{crc32b:08x} 匹配? {crc32b == int.from_bytes(dend_val, 'little')}")
    # 试试其他常见: adler32
    adler = zlib.adler32(fdat_data)
    print(f"Adler32: 0x{adler:08x} 匹配? {adler == int.from_bytes(dend_val, 'little')}")
    return crc32

official = r"更新固件_v3.04\固件明文备份\官方原版回刷用\FirmwareData_user_AF051SF_LENS_B0202_M0301.dat"
v601 = r"更新固件_v6.01_光圈速度\FirmwareData_user_AF051SF_LENS_B0202_M0301.dat"
check(official, "官方原版 v3.01")
check(v601, "我的 v6.01")
