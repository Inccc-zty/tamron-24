#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""build_v6_mode_fast.py — v6 实验固件: 强制光圈走快模式

【突破点】01_事实_镜头行为/光圈模式位开关_2026-10-19.md

  0x08039A00 决定光圈走快模式还是慢模式:
      if ([0x20002780+0x20] == 0 || == 0xFFFF):  模式位 = 1  (快, 限幅 5)
      else:                                      模式位 = 0  (慢, 限幅 35)
  其中 [0x20002780+0x20] 是**光圈目标位置**。
  => 只有全开/全闭(两端)走得快, 所有中间档位都走慢模式, 迭代次数多 7 倍。

  这解释了"光圈慢"的真正来源: 正常调档永远在中间位置移动, 永远踩慢模式。

【本补丁】把 0x08039A2C 的 movs r0,#0 改成 movs r0,#1 (1 字节)
  效果: 无论目标是什么, 模式位永远置 1 => 永远走快模式。

【仿真验证】(t_mode.py)
  目标=350 (真机中间档):
      原版  模式位=0  限幅后步数 19,35,9,35,9,2  (累计 109)
      补丁  模式位=1  限幅后步数 3,5,1,5,1        (累计 15)
      完整序列 0x00..0x1D 照常走通, 一位不变

【与 v5 的关系】两者独立, 可叠加:
  v5  = 上层 9 个时间门 17/11->1 + 电机 3 处沉淀 50->10   (12 字节)
  v6  = 模式位强制置 1                                    (1 字节)

用法: python build_v6_mode_fast.py [--with-v5]
输出: 更新固件_光圈提速_v3/FirmwareData_AF051SF_LENS_IRIS_MODE_v6.dat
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

WITH_V5 = '--with-v5' in sys.argv
SRC_PLAIN = os.path.join(ROOT, 'F051_明文FDAT_UDTRFIRM.bin')
SRC_DAT = os.path.join(ROOT, 'FirmwareData_user_AF051SF_LENS_B0202_M0301.dat')
SRC_FW = os.path.join(HERE, 'fw_F051_ver03.bin')
OUT_DIR = os.path.join(HERE, '更新固件_光圈提速_v3')
OUT_DAT = os.path.join(
    OUT_DIR,
    'FirmwareData_AF051SF_LENS_IRIS_MODE_v6%s.dat' % ('_full' if WITH_V5 else ''))
VER_MAJOR = 4

# v6: 模式位强制置 1
MODE_OFF = 0x08039A2C - 0x08000000        # 文件偏移 0x39A2C
# v5: 上层 9 个时间门 + 电机 3 处沉淀
GATES = [0x3A01E, 0x3A060, 0x3A104, 0x3A14A, 0x3A186,
         0x3A1F8, 0x3A23C, 0x3A278, 0x3A2E0]
SETTLE = [0x49604, 0x49644, 0x496E2]



def crc32(b):
    return '%08X' % (binascii.crc32(b) & 0xFFFFFFFF)


def main():
    plain = bytearray(open(SRC_PLAIN, 'rb').read())
    ff = fdat.readFdat(_io.BytesIO(bytes(plain)))
    ff.firmware.seek(0)
    tar_bytes = bytearray(ff.firmware.read())
    tin = tarfile.open(fileobj=_io.BytesIO(bytes(tar_bytes)), mode='r:')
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
    print('--- v6: 模式位强制置 1 ---')
    o = MODE_OFF
    b = new_fw[o:o + 2]
    if not (b[0] == 0x00 and b[1] == 0x20):
        print('  ✗ @%06X 字节不符: %s (期望 0020 = movs r0,#0)' % (o, b.hex()))
        return 1
    new_fw[o] = 0x01
    print('  ✓ @%06X (运行 0x%08X)  movs r0,#0 -> #1'
          % (o, 0x08000000 + o))
    print('     效果: 光圈模式位永远置 1 => 永远走快模式(限幅5而非35)')

    if WITH_V5:
        print()
        print('--- 叠加 v5: 上层 9 时间门 17/11->1 ---')
        for off in GATES:
            bb = new_fw[off:off + 4]
            if not (bb[0] == 0xB9 and bb[1] == 0xF1 and bb[3] == 0x0F):
                print('  ✗ @%06X 字节不符: %s' % (off, bb.hex()))
                return 1
            new_fw[off + 2] = 1
            print('  ✓ @%06X  %d -> 1' % (off, bb[2]))
        print('--- 叠加 v5: 电机 3 处沉淀 50->10 ---')
        for off in SETTLE:
            bb = new_fw[off:off + 2]
            if not (bb[0] == 0x32 and bb[1] == 0x20):
                print('  ✗ @%06X 字节不符: %s' % (off, bb.hex()))
                return 1
            new_fw[off] = 10
            print('  ✓ @%06X  50 -> 10' % off)

    print()
    print('--- 版本号 major 3 -> %d ---' % VER_MAJOR)
    for off in (0x02DD84, 0x02DD88, 0x02DD8C):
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
    assert fields[1].decode().lower() == crc32(orig_fw).lower()
    fields[1] = new_crc.lower().encode()
    new_sum = b','.join(fields).ljust(acc.size, b'\x00')
    tar_bytes[acc_off:acc_off + acc.size] = new_sum
    print('accsy.sum CRC 已同步: %s -> %s' % (crc32(orig_fw), new_crc))

    # 重打包
    new_plain = bytearray(plain)
    new_plain[ff.firmware.offset:ff.firmware.offset + ff.firmware.size] = \
        tar_bytes[:ff.firmware.size]
    new_plain = bytes(new_plain)
    new_ver = '%d.%02d' % (VER_MAJOR, int(ff.version.split('.')[1]))
    nf = _io.BytesIO()
    fdat.writeFdat(fdat.FdatFile(model=ff.model, region=ff.region,
                                 version=new_ver, isAccessory=ff.isAccessory,
                                 firmware=_io.BytesIO(
                                     new_plain[ff.firmware.offset:
                                               ff.firmware.offset + ff.firmware.size]),
                                 fs=_io.BytesIO(
                                     new_plain[ff.fs.offset:
                                               ff.fs.offset + ff.fs.size])), nf)
    enc = fdat.encryptFdat(nf, 'CXD4132').read()

    orig_ufu = open(SRC_DAT, 'rb').read()
    out = bytearray(b'\x89UFU\r\n\x1a\n')
    off = 8
    rep = False
    while off < len(orig_ufu):
        (L,) = struct.unpack_from('>I', orig_ufu, off)
        c = orig_ufu[off + 4:off + 8]
        d = orig_ufu[off + 8:off + 8 + L]
        if c == b'FDAT':
            assert len(enc) == L
            d = enc
            rep = True
        if c != b'DEND':
            out += struct.pack('>I', len(d)) + c + d
        off += 8 + L
    assert rep
    out += struct.pack('>I', 4) + b'DEND' + struct.pack(
        '>I', zlib.crc32(bytes(out)) & 0xFFFFFFFF)
    assert len(out) == len(orig_ufu)

    os.makedirs(OUT_DIR, exist_ok=True)
    open(OUT_DAT, 'wb').write(bytes(out))
    print()
    print('已生成: %s  (%d B)' % (OUT_DAT, len(out)))

    # 往返验证
    blob = bytes(out)
    ch = {}
    order = []
    o = 8
    while o < len(blob):
        (L,) = struct.unpack_from('>I', blob, o)
        ch[blob[o + 4:o + 8]] = blob[o + 8:o + 8 + L]
        order.append((blob[o + 4:o + 8], o, L))
        o += 8 + L
    body_end = next(x for t, x, _ in order if t == b'DEND')
    stored = struct.unpack('>I', ch[b'DEND'])[0]
    calc = zlib.crc32(blob[:body_end]) & 0xFFFFFFFF
    _, dec = fdat.decryptFdat(_io.BytesIO(ch[b'FDAT']))
    dec.seek(0)
    ff2 = fdat.readFdat(_io.BytesIO(dec.read()))
    ff2.firmware.seek(0)
    tin2 = tarfile.open(fileobj=_io.BytesIO(ff2.firmware.read()), mode='r:')
    ok = False
    for m in tin2.getmembers():
        if m.name.endswith('ACCYFIRM.BIN'):
            ok = (tin2.extractfile(m).read() == bytes(new_fw))
    print('往返验证: DEND CRC %s | 固件一致 %s | 版本 %s'
          % ('✓' if stored == calc else '✗', '✓' if ok else '✗', ff2.version))
    if stored != calc or not ok:
        print('✗ 验证失败, 不要拿去刷')
        return 1
    print()
    print('✓✓ 通过。真机验证要点:')
    print('   1. 刷完确认版本变 %s' % new_ver)
    print('   2. 实测光圈在各档位间的移动速度 (预期明显变快)')
    print('   3. ★ 重点听声音/看是否丢步 —— 每步物理量比原来大, 这是主要风险')
    print('   4. 若丢步: 退回只改 9 个时间门的 v5 (不动运动学, 零此风险)')
    return 0


if __name__ == '__main__':
    sys.exit(main())
