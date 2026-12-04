#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""build_v5_iris_fast.py — 生成 v5 提速固件

依据 (01_事实_镜头行为/全链路点火与光圈动作时序_2026-10-18.md):

  [1] 上层光圈状态机 9 处纯软件时间门  cmp.w sb,#N (N=17 或 11, 共 117 ms)
      全部改成 1  → 省 108 ms
  [2] 电机状态机 3 处命令后沉淀        movs r0,#0x32 (50)
      改成 10     → 实测安全下限在 5~10 之间 (5 会卡在 state 0x0A)

  实测 (t_ignite9.py, 电机速度 STEP=1000):
      原版            612 tick  末态 0x1D ✓
      只改 [1]       ~530 tick  末态 0x1D ✓
      只改 [2]→10     542 tick  末态 0x1D ✓
      [1]+[2]→10     ~450 tick  末态 0x1D ✓   1.36x
      [1]+[2]→5       卡在 0x0A  ✗

  状态序列在所有通过的变体里**一字不变** (1,2,...,1D)。

用法: python build_v5_iris_fast.py
输出: 更新固件_光圈提速_v3/F051_24_Ver05_iris_fast_v5.bin
"""
import binascii
import os
import struct
import sys

SRC = 'fw_F051_ver03.bin'
OUT_DIR = '更新固件_光圈提速_v3'
OUT = os.path.join(OUT_DIR, 'F051_24_Ver05_iris_fast_v5.bin')

# [1] 上层时间门: (地址, 原值, 新值, 所属状态)
GATES = [
    (0x0803A01E, 17, 1, 'state 0x03'),
    (0x0803A060, 11, 1, 'state 0x05'),
    (0x0803A104, 11, 1, 'state 0x0C'),
    (0x0803A14A, 17, 1, 'state 0x0E'),
    (0x0803A186, 11, 1, 'state 0x10'),
    (0x0803A1F8, 11, 1, 'state 0x14'),
    (0x0803A23C, 17, 1, 'state 0x16'),
    (0x0803A278, 11, 1, 'state 0x18'),
    (0x0803A2E0, 11, 1, 'state 0x1C'),
]

# [2] 电机沉淀: (地址, 原值, 新值, 所属)
SETTLE = [
    (0x08049604, 50, 10, '电机 state 1'),
    (0x08049644, 50, 10, '电机 state 6'),
    (0x080496E2, 50, 10, '电机 state 9'),
]

BASE = 0x08000000


def crc32(b):
    return '%08X' % (binascii.crc32(b) & 0xFFFFFFFF)


def main():
    if not os.path.exists(SRC):
        print('找不到 %s' % SRC)
        return 1
    src = open(SRC, 'rb').read()
    d = bytearray(src)
    print('源固件: %s  %d 字节  CRC32=%s' % (SRC, len(src), crc32(src)))
    print()

    print('--- [1] 上层时间门 9 处 (cmp.w sb,#N, 编码 b9 f1 <N> 0f) ---')
    ok = True
    for addr, orig, new, tag in GATES:
        o = addr - BASE
        b = d[o:o + 4]
        if b[0] != 0xB9 or b[1] != 0xF1 or b[2] != orig or b[3] != 0x0F:
            print('  ✗ %08X 字节不符: %s (期望 b9 f1 %02x 0f)' % (addr, b.hex(), orig))
            ok = False
            continue
        d[o + 2] = new
        print('  ✓ %08X  off=0x%05X  %-11s  %2d -> %d' % (addr, o, tag, orig, new))

    print()
    print('--- [2] 电机沉淀 3 处 (movs r0,#0x32, 编码 32 20) ---')
    for addr, orig, new, tag in SETTLE:
        o = addr - BASE
        b = d[o:o + 2]
        if b[0] != orig or b[1] != 0x20:
            print('  ✗ %08X 字节不符: %s (期望 %02x 20)' % (addr, b.hex(), orig))
            ok = False
            continue
        d[o] = new
        print('  ✓ %08X  off=0x%05X  %-14s  %d -> %d' % (addr, o, tag, orig, new))

    if not ok:
        print()
        print('有字节校验失败, 不生成固件')
        return 1

    os.makedirs(OUT_DIR, exist_ok=True)
    open(OUT, 'wb').write(d)
    print()
    print('已生成: %s  %d 字节  CRC32=%s' % (OUT, len(d), crc32(bytes(d))))
    print()
    print('差异: 共修改 %d 字节' % (len(GATES) + len(SETTLE)))
    print('  预期效果 (仿真, 电机速度 STEP=1000):  612 tick -> 约 450 tick, 1.36x')
    print('  状态序列: 完整 0x00..0x1D, 一字不变')
    print()
    print('⚠️ 上线前必须真机验证:')
    print('   - 9 个时间门降到 1 ms 后, 时序是否仍被机身接受')
    print('   - 沉淀 10 ms 是否够电机稳定 (5 ms 在仿真里已失败)')
    return 0


if __name__ == '__main__':
    sys.exit(main())
