# -*- coding: utf-8 -*-
"""精确定位 DEND（用 chunk 解析），验证 DEND = CRC32 算法。"""
import zlib, os, sys

def parse_chunks(d):
    """UFU 容器：从偏移 8 开始，[len(4BE)][magic(4)][data]"""
    chunks = []
    o = 8
    while o + 8 <= len(d):
        L = int.from_bytes(d[o:o+4], 'big')
        c = d[o+4:o+8]
        data = d[o+8:o+8+L]
        chunks.append((c, o, L))
        o += 8 + L
    return chunks

def check(fname, label):
    with open(fname, 'rb') as f:
        d = f.read()
    chunks = parse_chunks(d)
    print(f"=== {label} ===")
    last = None
    for c, o, L in chunks:
        print(f"  {c.decode('ascii','replace')} @0x{o:06x} len={L}")
        last = (c, o, L)
    # 找到真正的 DEND（最后一个或结构上的）
    dend = [x for x in chunks if x[0] == b'DEND']
    if not dend:
        print("  无 DEND chunk!"); return
    c, o, L = dend[0]
    dend_val = int.from_bytes(d[o+8:o+8+4], 'big')
    body = d[:o]  # 到 DEND chunk 前
    calc = zlib.crc32(body) & 0xFFFFFFFF
    print(f"  DEND @0x{o:06x} 存储值: 0x{dend_val:08x}")
    print(f"  CRC32(body): 0x{calc:08x}")
    print(f"  匹配: {'✓' if calc == dend_val else '✗'}")
    # 尝试不同 CRC32 变体
    # 变体1: 不含 8 字节 magic
    body2 = d[8:o]
    calc2 = zlib.crc32(body2) & 0xFFFFFFFF
    print(f"  CRC32(无magic body): 0x{calc2:08x} 匹配: {'✓' if calc2 == dend_val else '✗'}")
    # 变体2: 只 FDAT 数据
    fdat = [x for x in chunks if x[0] == b'FDAT']
    if fdat:
        fc, fo, fL = fdat[0]
        fdata = d[fo+8:fo+8+fL]
        calc3 = zlib.crc32(fdata) & 0xFFFFFFFF
        print(f"  CRC32(FDAT数据): 0x{calc3:08x} 匹配: {'✓' if calc3 == dend_val else '✗'}")
    print()

for f, l in [
    (r"更新固件_v3.04\固件明文备份\官方原版回刷用\FirmwareData_user_AF051SF_LENS_B0202_M0301.dat", "官方原版"),
    (r"更新固件_v6.01_光圈速度\FirmwareData_user_AF051SF_LENS_B0202_M0301.dat", "用户刷的 v6.01"),
]:
    if os.path.exists(f):
        check(f, l)
    else:
        print(f"{l}: 不存在")
