#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""verify_v5_dat.py — 独立验证磁盘上的 v5 成品包是否真的可烧

只读, 不修改任何文件。验证三层:
  1. UFU 容器: FDAT 段存在 + DEND CRC 自洽
  2. FDAT 内 tar: ACCYFIRM.BIN 的 12 字节是否 = v5(9门=1, 3沉淀=10)
  3. accsy.sum 的 CRC32 是否等于该固件真实 CRC (bootloader 会查这个)

用法: python verify_v5_dat.py
"""
import binascii
import io
import os
import struct
import sys
import tarfile
import zlib

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, '..', '..'))
sys.path.insert(0, ROOT)
from fwtool.sony import fdat  # noqa: E402

DAT = os.path.join(HERE, '更新固件_光圈提速_v3',
                   'FirmwareData_AF051SF_LENS_IRIS_SPEED_v5.dat')
GATES = [0x3A01E, 0x3A060, 0x3A104, 0x3A14A, 0x3A186,
         0x3A1F8, 0x3A23C, 0x3A278, 0x3A2E0]
SETTLE = [0x49604, 0x49644, 0x496E2]


def crc32(b):
    return '%08X' % (binascii.crc32(b) & 0xFFFFFFFF)


def main():
    if not os.path.exists(DAT):
        print('✗ 找不到 %s' % DAT)
        return 1
    blob = open(DAT, 'rb').read()
    print('包: %s' % os.path.basename(DAT))
    print('大小: %d B' % len(blob))
    assert blob[:8] == b'\x89UFU\r\n\x1a\n', '不是 UFU 容器'
    print('魔数: UFU ✓')

    # ---- 1. 分段 + DEND CRC ----
    segs, order, off = {}, [], 8
    while off < len(blob):
        (L,) = struct.unpack_from('>I', blob, off)
        c = blob[off + 4:off + 8]
        segs[c] = blob[off + 8:off + 8 + L]
        order.append((c, off, L))
        off += 8 + L
    print('段: %s' % ', '.join('%s(%d)' % (c.decode('latin1'), L)
                               for c, _, L in order))
    body_end = next(o for c, o, _ in order if c == b'DEND')
    stored = struct.unpack('>I', segs[b'DEND'])[0]
    calc = zlib.crc32(blob[:body_end]) & 0xFFFFFFFF
    ok_dend = stored == calc
    print('1) DEND CRC: 存储=%08X 计算=%08X  %s'
          % (stored, calc, '✓' if ok_dend else '✗'))

    # ---- 2. 解 FDAT -> tar -> ACCYFIRM.BIN ----
    _, dec = fdat.decryptFdat(io.BytesIO(segs[b'FDAT']))
    dec.seek(0)
    ff = fdat.readFdat(io.BytesIO(dec.read()))
    print('   FDAT: model=%s region=%s version=%s'
          % (ff.model, ff.region, ff.version))
    ff.firmware.seek(0)
    tin = tarfile.open(fileobj=io.BytesIO(ff.firmware.read()), mode='r:')
    fw = sm = None
    for m in tin.getmembers():
        if m.name.endswith('ACCYFIRM.BIN'):
            fw = tin.extractfile(m).read()
        elif m.name.endswith('accsy.sum'):
            sm = tin.extractfile(m).read()
    assert fw is not None and sm is not None, 'tar 内缺 ACCYFIRM.BIN / accsy.sum'
    print('   ACCYFIRM.BIN: %d B  CRC32=%s' % (len(fw), crc32(fw)))

    # ---- 3. 12 字节核对 ----
    print('2) v5 补丁字节核对:')
    ok12 = True
    for o in GATES:
        v = fw[o + 2]
        good = (fw[o] == 0xB9 and fw[o + 1] == 0xF1 and fw[o + 3] == 0x0F
                and v == 1)
        ok12 &= good
        print('   %08X 门  cmp.w #%-2d  %s' % (0x08000000 + o, v, '✓' if good else '✗'))
    for o in SETTLE:
        v = fw[o]
        good = (fw[o + 1] == 0x20 and v == 10)
        ok12 &= good
        print('   %08X 沉淀 movs #%-3d %s' % (0x08000000 + o, v, '✓' if good else '✗'))

    # ---- 4. accsy.sum CRC ----
    fields = sm.rstrip(b'\x00').split(b',')
    sum_crc = fields[1].decode()
    real_crc = crc32(fw)
    ok_sum = sum_crc.lower() == real_crc.lower()
    print('3) accsy.sum CRC: 包内=%s 实际=%s  %s'
          % (sum_crc, real_crc, '✓' if ok_sum else '✗'))

    print('')
    allok = ok_dend and ok12 and ok_sum
    print('=== 结论: %s ===' % ('成品包完整可烧 ✓' if allok else '存在缺陷 ✗'))
    print('   DEND 自洽=%s  12字节=%s  accsy.sum=%s'
          % (ok_dend, ok12, ok_sum))
    return 0 if allok else 1


if __name__ == '__main__':
    sys.exit(main())
