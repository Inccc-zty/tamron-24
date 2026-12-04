#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""build_v7_cap.py — v7 补丁: 只降慢模式步数限幅 (1 字节)

【改什么】
  0x0803A678 步数转换+限幅函数:
      模式==1 (两端/快): 步数 = 960*(传入/6)/12500, 上限 5
      模式!=1 (中间/慢): 步数 = 960*传入/12500,     上限 35   ← 只改这个 35
  文件偏移 0x3A6BE: movs r1,#0x23 (35)

【为什么这样改】
  模式位有 4 个读者, 快模式是"开环冲刺"(不做编码器修正), 慢模式是
  "闭环精定位"。强制快模式(v6)会把中间档位也改成开环。
  v7 只降慢模式的迭代次数, 闭环控制/编码器修正/目标推导全部保留。

  实测 (t_mode.py, 目标=350): 限幅 35->20/12/8, 29 态序列完整走通,
  且 mode 保持 0。

用法:
  python build_v7_cap.py            # 默认 20
  python build_v7_cap.py 12
  python build_v7_cap.py --all      # 20 / 12 / 8 三个都出
"""
import binascii
import io
import os
import sys
import tarfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, '..', '..'))
sys.path.insert(0, ROOT)
from fwtool.sony import fdat   # noqa: E402

SRC_PLAIN = os.path.join(ROOT, 'F051_明文FDAT_UDTRFIRM.bin')
OUT_DIR = os.path.join(HERE, '更新固件_光圈提速_v3')

CAP_OFF = 0x3A6BE            # movs r1,#0x23 (35) 的文件偏移
VER_OFFS = (0x02DD84, 0x02DD88, 0x02DD8C)
VER_MAJOR = 6


def crc32(b):
    return '%08X' % (binascii.crc32(b) & 0xFFFFFFFF)


def build(cap):
    plain = bytearray(open(SRC_PLAIN, 'rb').read())
    ff = fdat.readFdat(io.BytesIO(bytes(plain)))
    ff.firmware.seek(0)
    tar_bytes = bytearray(ff.firmware.read())
    tin = tarfile.open(fileobj=io.BytesIO(bytes(tar_bytes)), mode='r:')
    tgt = acc = None
    for m in tin.getmembers():
        if m.name.endswith('ACCYFIRM.BIN'):
            tgt = m
        if m.name.endswith('accsy.sum'):
            acc = m
    orig_fw = tin.extractfile(tgt).read()
    print('官方 ACCYFIRM.BIN: %d B  CRC32=%s' % (len(orig_fw), crc32(orig_fw)))

    new_fw = bytearray(orig_fw)

    print()
    print('--- v7: 慢模式步数限幅 35 -> %d ---' % cap)
    b = new_fw[CAP_OFF:CAP_OFF + 2]
    if not (b[0] == 0x23 and b[1] == 0x21):
        print('  ✗ @%06X 字节不符: %s (期望 2321 = movs r1,#0x23)' % (CAP_OFF, b.hex()))
        return 1
    if not (0 < cap < 35):
        print('  ✗ cap 必须在 1..34 之间')
        return 1
    new_fw[CAP_OFF] = cap
    print('  ✓ @%06X (运行 0x%08X)  movs r1,#0x23 -> #0x%02X'
          % (CAP_OFF, 0x08000000 + CAP_OFF, cap))
    print('     效果: 中间档位闭环迭代 35 -> %d 次, 控制策略不变' % cap)

    print()
    print('--- 版本号 major 3 -> %d ---' % VER_MAJOR)
    for off in VER_OFFS:
        old = bytes(new_fw[off:off + 4])
        new_fw[off + 1] = VER_MAJOR
        print('  ✓ @%06X  %s -> %s' % (off, old.hex(), bytes(new_fw[off:off + 4]).hex()))

    diff = [i for i in range(len(orig_fw)) if orig_fw[i] != new_fw[i]]
    new_crc = crc32(bytes(new_fw))
    print()
    print('共修改 %d 字节, CRC32 %s -> %s' % (len(diff), crc32(orig_fw), new_crc))
    print('运行地址: %s' % ', '.join('0x%08X' % (0x08000000 + i) for i in diff))

    # 写回 tar
    tar_bytes[tgt.offset_data:tgt.offset_data + len(new_fw)] = new_fw
    acc_off = acc.offset_data
    old_sum = bytes(tar_bytes[acc_off:acc_off + acc.size])
    fields = old_sum.rstrip(b'\x00').split(b',')
    assert fields[1].decode().lower() == crc32(orig_fw).lower(), \
        'accsy.sum CRC 与固件不符: %s vs %s' % (fields[1], crc32(orig_fw))
    fields[1] = new_crc.lower().encode()
    new_sum = b','.join(fields).ljust(acc.size, b'\x00')
    tar_bytes[acc_off:acc_off + acc.size] = new_sum

    # 重新加密 FDAT
    new_fdat_buf = io.BytesIO()
    ff.firmware.seek(0)
    fdat.writeFdat(fdat.FdatFile(model=ff.model, region=ff.region,
                                 version='%d.%02d' % (VER_MAJOR,
                                                      int(ff.version.split('.')[1])),
                                 isAccessory=ff.isAccessory,
                                 firmware=io.BytesIO(bytes(tar_bytes)),
                                 fs=ff.fs),
                   new_fdat_buf)
    new_plain = new_fdat_buf.getvalue()

    # 重新包 .dat (段结构模板来自官方 .dat)
    orig_ufu = open(os.path.join(ROOT,
                                 'FirmwareData_user_AF051SF_LENS_B0202_M0301.dat'),
                    'rb').read()
    segs = []
    o = 8
    while o + 8 <= len(orig_ufu):
        L = int.from_bytes(orig_ufu[o:o + 4], 'big')
        tag = orig_ufu[o + 4:o + 8]
        if tag == b'DEND' or L > len(orig_ufu):
            break
        segs.append((tag, orig_ufu[o + 8:o + 8 + L]))
        o += 8 + L
    out = bytearray(b'\x89UFU\r\n\x1a\n')
    for tag, val in segs:
        if tag == b'FDAT':
            val = new_plain
        out += len(val).to_bytes(4, 'big') + tag + val
    crc = binascii.crc32(bytes(out)) & 0xFFFFFFFF
    out += (4).to_bytes(4, 'big') + b'DEND' + crc.to_bytes(4, 'big')

    os.makedirs(OUT_DIR, exist_ok=True)
    name = 'FirmwareData_AF051SF_LENS_IRIS_CAP%d_v7.dat' % cap
    path = os.path.join(OUT_DIR, name)
    open(path, 'wb').write(bytes(out))
    print()
    print('已生成: %s  (%d B)' % (path, len(out)))

    # ---- 往返验证 ----
    print()
    print('=== 往返验证 ===')
    chk = bytearray(open(path, 'rb').read())
    # .dat 是容器: 先从段里取出 FDAT 再解密
    fdat_seg = None
    o = 8
    while o + 8 <= len(chk):
        L = int.from_bytes(chk[o:o + 4], 'big')
        tag = bytes(chk[o + 4:o + 8])
        if tag == b'DEND' or L > len(chk):
            break
        if tag == b'FDAT':
            fdat_seg = bytes(chk[o + 8:o + 8 + L])
        o += 8 + L
    assert fdat_seg, '没找到 FDAT 段'
    ff2 = fdat.readFdat(io.BytesIO(fdat_seg))
    ff2.firmware.seek(0)
    t2 = ff2.firmware.read()
    tin2 = tarfile.open(fileobj=io.BytesIO(t2), mode='r:')
    fw_back = None
    for m in tin2.getmembers():
        if m.name.endswith('ACCYFIRM.BIN'):
            fw_back = tin2.extractfile(m).read()
    print('  固件解回逐字节一致 :', '是' if fw_back == bytes(new_fw) else '否!')
    print('  DEND CRC 存储=计算  : %08X / %08X  %s'
          % (int.from_bytes(chk[-4:], 'big'), crc,
             '一致' if int.from_bytes(chk[-4:], 'big') == crc else '不一致!'))
    ok = (fw_back == bytes(new_fw)
          and int.from_bytes(chk[-4:], 'big') == crc)
    print()
    print('✓✓ 通过 —— 可交给官方工具刷' if ok else '✗✗ 验证失败')
    return 0


def main():
    if '--all' in sys.argv:
        for c in (20, 12, 8):
            print('=' * 60)
            print('### v7 限幅 %d ###' % c)
            print('=' * 60)
            build(c)
            print()
        return 0
    cap = 20
    for a in sys.argv[1:]:
        if a.isdigit():
            cap = int(a)
    build(cap)


if __name__ == '__main__':
    sys.exit(main())
