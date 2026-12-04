#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""build_v5_dat.py — 把 v5 提速固件打包成官方可刷的 .dat

【为什么需要这个脚本】
  仿真里改的是 ACCYFIRM.BIN (391168 B 裸镜像)。
  真机刷的是 FirmwareData_*.dat (524440 B 容器)，结构:
      .dat = 魔数 \x89UFU + 若干段(tag/len/value) + DEND(CRC32)
      其中 FDAT 段 = CXD4132 加密的明文固件
      明文固件 = tar 包
      tar 包 = 1100_accsy/ACCYFIRM.BIN + 1101_accsy_sum/accsy.sum

  accsy.sum 里记着 ACCYFIRM.BIN 的 CRC32。
  历史事故 (所有失败方法汇总 第13条): v6.01 改了固件字节却没更新 accsy.sum,
  镜头 bootloader 校验失败 -> 拒绝写入/回滚。本脚本补上这一步。

【v5 的改动 (与 build_v5_iris_fast.py 完全一致)】
  上层时间门 9 处 (cmp.w sb,#N, 编码 b9 f1 <N> 0f, 只改第3字节):
      0x3A01E 17->1   0x3A060 11->1   0x3A104 11->1   0x3A14A 17->1
      0x3A186 11->1   0x3A1F8 11->1   0x3A23C 17->1   0x3A278 11->1
      0x3A2E0 11->1
  电机沉淀 3 处 (movs r0,#0x32, 编码 32 20, 只改第1字节):
      0x49604 50->10  0x49644 50->10  0x496E2 50->10
  注意: 上面都是**文件偏移**, 运行地址 = 偏移 + 0x08000000

【安全策略】
  只在 tar 字节流里**原地替换** ACCYFIRM.BIN 的数据区和 accsy.sum 的 CRC 串,
  tar 的大小、块结构、目录项全部保持不变 —— 避免重打 tar 引发任何结构差异。

用法: python build_v5_dat.py
输出: 03_仿真环境/更新固件_光圈提速_v3/FirmwareData_AF051SF_LENS_IRIS_SPEED_v5.dat
"""
import binascii
import io as _io
import os
import struct
import sys
import tarfile
import zlib

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, '..', '..'))
sys.path.insert(0, ROOT)
from fwtool.sony import fdat   # noqa: E402

# 明文 FDAT (已由 fwtool 从官方 .dat 解出), fdat.readFdat 要的是它而不是 .dat
SRC_PLAIN = os.path.join(ROOT, 'F051_明文FDAT_UDTRFIRM.bin')
SRC_DAT = os.path.join(ROOT, 'FirmwareData_user_AF051SF_LENS_B0202_M0301.dat')
SRC_FW = os.path.join(HERE, 'fw_F051_ver03.bin')
# 版本号 major 3 -> 4: 工具只认 major 递进, minor 递进会被判"无需更新"(历史第7条)
VER_MAJOR = 4
OUT_DIR = os.path.join(HERE, '更新固件_光圈提速_v3')
OUT_DAT = os.path.join(OUT_DIR, 'FirmwareData_AF051SF_LENS_IRIS_SPEED_v5.dat')

# (文件偏移, 原值, 新值, 说明)
GATES = [
    (0x3A01E, 17, 1, '上层 state 0x03'),
    (0x3A060, 11, 1, '上层 state 0x05'),
    (0x3A104, 11, 1, '上层 state 0x0C'),
    (0x3A14A, 17, 1, '上层 state 0x0E'),
    (0x3A186, 11, 1, '上层 state 0x10'),
    (0x3A1F8, 11, 1, '上层 state 0x14'),
    (0x3A23C, 17, 1, '上层 state 0x16'),
    (0x3A278, 11, 1, '上层 state 0x18'),
    (0x3A2E0, 11, 1, '上层 state 0x1C'),
]
SETTLE = [
    (0x49604, 50, 10, '电机 state 1'),
    (0x49644, 50, 10, '电机 state 6'),
    (0x496E2, 50, 10, '电机 state 9'),
]


def crc32(b):
    return '%08X' % (binascii.crc32(b) & 0xFFFFFFFF)


def main():
    for p in (SRC_PLAIN, SRC_DAT, SRC_FW):
        if not os.path.exists(p):
            print('找不到 %s' % p)
            return 1

    plain = bytearray(open(SRC_PLAIN, 'rb').read())
    print('明文 FDAT: %s  %d B' % (os.path.basename(SRC_PLAIN), len(plain)))

    # 1) 解出 tar 包
    ff = fdat.readFdat(_io.BytesIO(bytes(plain)))
    ff.firmware.seek(0)
    tar_bytes = bytearray(ff.firmware.read())
    print('FDAT 内 tar 包: %d B' % len(tar_bytes))

    tin = tarfile.open(fileobj=_io.BytesIO(bytes(tar_bytes)), mode='r:')
    tgt = acc = None
    for m in tin.getmembers():
        if m.name.endswith('ACCYFIRM.BIN'):
            tgt = m
        if m.name.endswith('accsy.sum'):
            acc = m
    assert tgt and acc, 'tar 里找不到 ACCYFIRM.BIN / accsy.sum'

    orig_fw = tin.extractfile(tgt).read()
    print('tar 内 ACCYFIRM.BIN: %d B  CRC32=%s' % (len(orig_fw), crc32(orig_fw)))
    print('tar 内 accsy.sum  : %r' % tin.extractfile(acc).read())

    # 2) 确认仿真的裸镜像就是官方固件本体
    sim_fw = open(SRC_FW, 'rb').read()
    if sim_fw != orig_fw:
        print('⚠ 裸镜像与 tar 内 ACCYFIRM.BIN 不一致!')
        print('  仿真镜像 CRC32=%s  官方 CRC32=%s' % (crc32(sim_fw), crc32(orig_fw)))
        print('  (仍按官方固件为基准继续)')
    else:
        print('✓ 仿真裸镜像与官方 ACCYFIRM.BIN 逐字节一致')

    # 3) 改 12 字节 (在 tar 里的 ACCYFIRM.BIN 数据区上改)
    new_fw = bytearray(orig_fw)
    print()
    print('--- 上层时间门 9 处 ---')
    for off, orig, new, tag in GATES:
        b = new_fw[off:off + 4]
        if not (b[0] == 0xB9 and b[1] == 0xF1 and b[2] == orig and b[3] == 0x0F):
            print('  ✗ @%06X 字节不符: %s (期望 b9 f1 %02x 0f)' % (off, b.hex(), orig))
            return 1
        new_fw[off + 2] = new
        print('  ✓ @%06X (运行 0x%08X)  %-16s %2d -> %d'
              % (off, 0x08000000 + off, tag, orig, new))
    print('--- 电机沉淀 3 处 ---')
    for off, orig, new, tag in SETTLE:
        b = new_fw[off:off + 2]
        if not (b[0] == orig and b[1] == 0x20):
            print('  ✗ @%06X 字节不符: %s (期望 %02x 20)' % (off, b.hex(), orig))
            return 1
        new_fw[off] = new
        print('  ✓ @%06X (运行 0x%08X)  %-16s %2d -> %d'
              % (off, 0x08000000 + off, tag, orig, new))

    # 3b) 版本号 major 3 -> 4 (三处, 见 build_v601_iris.py)
    print()
    print('--- 版本号 major 3 -> %d (三处) ---' % VER_MAJOR)
    for off in (0x02DD84, 0x02DD88, 0x02DD8C):
        old = bytes(new_fw[off:off + 4])
        new_fw[off + 1] = VER_MAJOR
        print('  ✓ @%06X (运行 0x%08X)  %s -> %s'
              % (off, 0x08000000 + off, old.hex(), bytes(new_fw[off:off + 4]).hex()))

    diff = [i for i in range(len(orig_fw)) if orig_fw[i] != new_fw[i]]
    print()
    print('共修改 %d 字节, 运行地址: %s'
          % (len(diff), ', '.join('0x%08X' % (0x08000000 + i) for i in diff)))
    new_crc = crc32(bytes(new_fw))
    print('固件 CRC32: %s -> %s' % (crc32(orig_fw), new_crc))

    # 4) 原地写回 tar 字节流
    #    注意: offset_data 是相对 **tar 包开头** 的偏移, 不要再加 firmware.offset
    #    (踩坑: 一度用 firmware.offset + offset_data, 结果把 391KB 写到了 tar 的
    #     128512 处, 冲掉 accsy.sum, 而 12 字节校验又全过 —— 静默错误)
    fw_off_in_tar = tgt.offset_data
    print()
    print('ACCYFIRM.BIN 在 tar 内的偏移: %d (大小 %d)' % (fw_off_in_tar, len(new_fw)))
    tar_bytes[fw_off_in_tar:fw_off_in_tar + len(new_fw)] = new_fw

    # 5) 更新 accsy.sum 里的 CRC32 (v6.01 漏掉的致命一步)
    acc_off_in_tar = acc.offset_data
    old_sum = bytes(tar_bytes[acc_off_in_tar:acc_off_in_tar + acc.size])
    print()
    print('--- 更新 accsy.sum ---')
    print('  旧: %r' % old_sum)
    fields = old_sum.rstrip(b'\x00').split(b',')
    # 字段: 0, CRC32, size, ?, ?, ?, owner, group, ?, ?, ACCYFIRM.BIN,
    # accsy.sum 里是小写 hex, crc32() 产出大写 —— 比较和写入都要统一
    assert fields[1].decode().lower() == crc32(orig_fw).lower(), \
        'accsy.sum CRC 与固件不符: %s vs %s' % (fields[1], crc32(orig_fw))
    fields[1] = new_crc.lower().encode()
    new_sum = b','.join(fields)
    assert len(new_sum) <= acc.size, 'accsy.sum 新串更长, 需重打 tar'
    new_sum = new_sum.ljust(acc.size, b'\x00')
    print('  新: %r' % new_sum.rstrip(b'\x00'))
    tar_bytes[acc_off_in_tar:acc_off_in_tar + acc.size] = new_sum

    # 6) 重写 FDAT + CXD4132 加密 + 重组 .dat
    new_plain = bytearray(plain)
    new_plain[ff.firmware.offset:ff.firmware.offset + ff.firmware.size] = \
        tar_bytes[:ff.firmware.size]
    new_plain = bytes(new_plain)

    new_ver = '%d.%02d' % (VER_MAJOR, int(ff.version.split('.')[1]))
    new_fdat_buf = _io.BytesIO()
    fdat.writeFdat(fdat.FdatFile(model=ff.model, region=ff.region,
                                 version=new_ver,
                                 isAccessory=ff.isAccessory,
                                 firmware=_io.BytesIO(
                                     new_plain[ff.firmware.offset:
                                               ff.firmware.offset + ff.firmware.size]),
                                 fs=_io.BytesIO(
                                     new_plain[ff.fs.offset:
                                               ff.fs.offset + ff.fs.size])),
                   new_fdat_buf)
    enc = fdat.encryptFdat(new_fdat_buf, 'CXD4132').read()

    # 段结构模板要用**官方 .dat**, 不是明文 FDAT
    # (踩坑: plain 此时已是明文 FDAT, 拿它分段自然找不到 FDAT)
    orig_ufu = open(SRC_DAT, 'rb').read()
    out = bytearray(b'\x89UFU\r\n\x1a\n')
    off = 8
    replaced = False
    while off < len(orig_ufu):
        (L,) = struct.unpack_from('>I', orig_ufu, off)
        c = orig_ufu[off + 4:off + 8]
        d = orig_ufu[off + 8:off + 8 + L]
        if c == b'FDAT':
            assert len(enc) == L, 'FDAT 段长度变化 %d -> %d' % (L, len(enc))
            d = enc
            replaced = True
        if c != b'DEND':
            out += struct.pack('>I', len(d)) + c + d
        off += 8 + L
    assert replaced, '没找到 FDAT 段'
    crc = zlib.crc32(bytes(out)) & 0xFFFFFFFF
    out += struct.pack('>I', 4) + b'DEND' + struct.pack('>I', crc)
    assert len(out) == len(orig_ufu), '输出大小变化 %d -> %d' % (len(orig_ufu), len(out))

    os.makedirs(OUT_DIR, exist_ok=True)
    open(OUT_DAT, 'wb').write(bytes(out))
    print()
    print('已生成: %s  (%d B)' % (OUT_DAT, len(out)))

    # 7) 往返验证: 解回来, 逐字节比对
    print()
    print('=== 往返验证 ===')
    blob = bytes(out)
    ch = {}
    order = []
    o = 8
    while o < len(blob):
        (L,) = struct.unpack_from('>I', blob, o)
        c = blob[o + 4:o + 8]
        d = blob[o + 8:o + 8 + L]
        ch[c] = d
        order.append((c, o, L))
        o += 8 + L
    body_end = next(x for t, x, _ in order if t == b'DEND')
    stored = struct.unpack('>I', ch[b'DEND'])[0]
    calc = zlib.crc32(blob[:body_end]) & 0xFFFFFFFF
    print('  DEND CRC: 存储=%08X 计算=%08X  %s'
          % (stored, calc, '✓' if stored == calc else '✗'))
    if stored != calc:
        return 1
    _, dec = fdat.decryptFdat(_io.BytesIO(ch[b'FDAT']))
    dec.seek(0)
    ff2 = fdat.readFdat(_io.BytesIO(dec.read()))
    ff2.firmware.seek(0)
    tin2 = tarfile.open(fileobj=_io.BytesIO(ff2.firmware.read()), mode='r:')
    ok_fw = ok_sum = False
    for m in tin2.getmembers():
        if m.name.endswith('ACCYFIRM.BIN'):
            got = tin2.extractfile(m).read()
            ok_fw = (got == bytes(new_fw))
            print('  ACCYFIRM.BIN 解回一致: %s  CRC32=%s'
                  % ('✓' if ok_fw else '✗', crc32(got)))
        if m.name.endswith('accsy.sum'):
            got = tin2.extractfile(m).read()
            ok_sum = (got == new_sum)
            print('  accsy.sum  解回一致: %s' % ('✓' if ok_sum else '✗'))
    print('  FDAT version=%s (原 %s)' % (ff2.version, ff.version))
    print()
    if ok_fw and ok_sum and stored == calc:
        print('✓✓ 全部通过 —— 这个 .dat 可以直接交给官方工具刷')
        print('  版本: %s -> %s (major 递进, 工具才会放行)' % (ff.version, new_ver))
        print()
        print('下一步 (硬件侧, 仿真管不到):')
        print('  1. 用官方 FirmwareUpdaterEgLens.exe 选这个 .dat')
        print('  2. 刷完确认镜头版本号变成 %s' % new_ver)
        print('  3. 然后实测光圈速度 (预期比原来快)')
        print('  4. 若被拒: 抓 USB 包看 bootloader 返回什么 sense code')
        return 0
    print('✗ 往返验证失败, 不要拿去刷')
    return 1


if __name__ == '__main__':
    sys.exit(main())
