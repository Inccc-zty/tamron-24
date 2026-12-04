# -*- coding: utf-8 -*-
"""验证 DEND = CRC32(UFU主体到DEND前) 是否正确。"""
import zlib, os, sys

def check(fname, label):
    with open(fname, 'rb') as f:
        d = f.read()
    dend_pos = d.find(b'DEND')
    if dend_pos < 0:
        print(f"{label}: 无 DEND"); return
    # DEND: 'DEND' + 4字节CRC32
    dend_crc = int.from_bytes(d[dend_pos+4:dend_pos+8], 'big')
    body = d[:dend_pos]  # 整个文件到 DEND 前（含8字节magic + chunks）
    calc = zlib.crc32(body) & 0xFFFFFFFF
    ok = (calc == dend_crc)
    print(f"{label}:")
    print(f"  DEND存储值: 0x{dend_crc:08x}")
    print(f"  CRC32(主体): 0x{calc:08x}")
    print(f"  匹配: {'✓' if ok else '✗ 不匹配!!!'}")
    print()
    return ok

files = [
    (r"更新固件_v3.04\固件明文备份\官方原版回刷用\FirmwareData_user_AF051SF_LENS_B0202_M0301.dat", "官方原版"),
    (r"更新固件_v6.01_光圈速度\FirmwareData_user_AF051SF_LENS_B0202_M0301.dat", "用户刷的 v6.01"),
    (r"FirmwareData_AF051SF_LENS_IRIS_SPEED_v6.01.dat", "build脚本输出 v6.01"),
    (r"FirmwareData_user_AF051SF_LENS_B0202_M0301.dat", "工作目录根 M0301"),
]
for f, l in files:
    if os.path.exists(f):
        check(f, l)
    else:
        print(f"{l}: 文件不存在 {f}")
