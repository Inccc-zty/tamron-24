#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""t_gate2.py — 上层光圈状态机的「时间门」收益对照实验

【发现】
  上层状态机 0x08039F0A 的 0x00..0x1D 里有 9 处纯软件时间门:
      cmp.w sb, #N   ; N = 17 或 11 ; 累计 117 tick
  地址 (全部已逐字节核对):
      0x0803A01E 17   state 0x03
      0x0803A060 11   state 0x05
      0x0803A104 11   state 0x0C
      0x0803A14A 17   state 0x0E
      0x0803A186 11   state 0x10
      0x0803A1F8 11   state 0x14
      0x0803A23C 17   state 0x16
      0x0803A278 11   state 0x18
      0x0803A2E0 11   state 0x1C
  字节形如 b9 f1 <N> 0f。

【实验】
  只改这 9 处, 其他全部冻结, 跑同一条完整闭环 (0x00 → 0x1D),
  量「总 tick」。同时用两种电机速度, 分离「软件开销」与「电机物理时间」。

用法: python t_gate2.py
"""
import os
import re
import shutil
import subprocess
import sys

PY = sys.executable
WORK = '_gate2_tmp'

# (地址, 原值, 说明)
GATES = [
    (0x0803A01E, 17, 's03'),
    (0x0803A060, 11, 's05'),
    (0x0803A104, 11, 's0C'),
    (0x0803A14A, 17, 's0E'),
    (0x0803A186, 11, 's10'),
    (0x0803A1F8, 11, 's14'),
    (0x0803A23C, 17, 's16'),
    (0x0803A278, 11, 's18'),
    (0x0803A2E0, 11, 's1C'),
]


def build(src, dst, v17=None, v11=None):
    data = bytearray(open(src, 'rb').read())
    for addr, orig, _ in GATES:
        if orig == 17 and v17 is None:
            continue
        if orig == 11 and v11 is None:
            continue
        new = v17 if orig == 17 else v11
        o = addr - 0x08000000
        assert data[o] == 0xB9 and data[o + 1] == 0xF1 and data[o + 3] == 0x0F, \
            '门字节不符 @%08X: %s' % (addr, data[o:o + 4].hex())
        data[o + 2] = new & 0xFF
    open(dst, 'wb').write(data)


def run(fw, max_tick, stepv):
    out = subprocess.run([PY, 't_ignite9.py', fw, str(max_tick), str(stepv)],
                         capture_output=True, text=True, encoding='utf-8',
                         errors='replace')
    txt = out.stdout + out.stderr
    m = re.search(r'RESULT final=(\d+) tick=(\d+) pos=(-?\d+) traj=(\d+) seq=([\d,A-F]*)', txt)
    if not m:
        return None
    return {'final': int(m.group(1)), 'tick': int(m.group(2)),
            'pos': int(m.group(3)), 'traj': int(m.group(4)),
            'seq': m.group(5)}


def main():
    src = 'fw_F051_ver03.bin'
    if not os.path.exists(src):
        print('找不到固件')
        return
    os.makedirs(WORK, exist_ok=True)

    cases = [
        ('原版 (17/11)', None, None),
        ('17→1', 1, None),
        ('11→1', None, 1),
        ('全→1', 1, 1),
        ('全→5', 5, 5),
    ]

    for stepv, tag in ((1000, '电机很快 (分离纯软件开销)'),):
        print('=' * 74)
        print('电机速度: STEP=%d   %s' % (stepv, tag))
        print('=' * 74)
        print('%-14s %8s %8s %6s   %s' % ('变体', '总tick', '相对', '末态', '状态序列长度'))
        base = None
        rows = []
        for name, v17, v11 in cases:
            dst = os.path.join(WORK, 'g2_%s_%s_%s.bin'
                               % (stepv, v17, v11))
            build(src, dst, v17, v11)
            r = run(dst, 900, stepv)
            if r is None:
                print('%-14s  失败' % name)
                continue
            if base is None:
                base = r['tick']
            n_seq = len(r['seq'].split(',')) if r['seq'] else 0
            rows.append((name, r['tick'], r['final'], n_seq))
            print('%-14s %8d %7.2fx 0x%02X   %d 段'
                  % (name, r['tick'], (base / r['tick']) if r['tick'] else 0,
                     r['final'], n_seq))
        print()

    # 清理中间固件
    shutil.rmtree(WORK, ignore_errors=True)


if __name__ == '__main__':
    main()
