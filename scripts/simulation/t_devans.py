#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""t_devans.py — 验证「设备芯片应答模型」，目标是零伪造点火

【上一轮的错】
  设备访问表 = 0x2000734C，每通道 0x24(36) 字节。
  我上轮把应答状态写在 0x2000734C+0x12 = 0x2000735E  ← 那是通道 0！
  但 0x08046ACA 调的是 `bl 0x0803147A` 且 r0=1 → 通道 1。
  ⇒ 正确地址 = 0x2000734C + 1*0x24 + 0x12 = 0x20007382

【本脚本】
  1. dump 设备表全部通道项
  2. 对通道 1 置应答状态 = 2
  3. 调握手状态机 0x08048D52(cmd=6)
  4. 检查 0x2000858A / 0x20008589 / PHASE
  5. 若 S89==2 → 调 类1[+0x08] → 验证 PHASE=6 + iris_start
  6. 跑真实节拍，看上层分派器 0x08039F0A 是否终于被调用

用法: python t_devans.py [通道号]
"""
import struct
import sys

from proto_sim import ProtoSim
from unicorn import UC_HOOK_CODE

FW = 'fw_F051_ver03.bin'
DEVTBL = 0x2000734C
STRIDE = 0x24
NCH = 6

FIELD_BASE = 0x20001E80
POLLPTR = 0x200083D0
PERMIT = 0x20008573
HSM = 0x08048D52
CLS1_P6 = 0x08033777
PHASE = 0x20008577
S89 = 0x20008589
S8A = 0x2000858A
IRIS_START = 0x08034ED0
UPPER = 0x08039F0A


def main():
    ch = int(sys.argv[1]) if len(sys.argv) > 1 else 1
    ps = ProtoSim(FW)
    assert ps.boot(), 'boot 失败'
    uc = ps.uc
    rd = ps.rd
    hit = {'iris': 0, 'up': 0}

    def on_code(u, addr, size, user):
        if addr == IRIS_START:
            hit['iris'] += 1
        elif addr == UPPER:
            hit['up'] += 1

    uc.hook_add(UC_HOOK_CODE, on_code, begin=IRIS_START, end=IRIS_START)
    uc.hook_add(UC_HOOK_CODE, on_code, begin=UPPER, end=UPPER)

    print('=' * 74)
    print('1) 设备访问表 0x%08X（每通道 0x%02X 字节）' % (DEVTBL, STRIDE))
    print('=' * 74)
    for c in range(NCH):
        base = DEVTBL + c * STRIDE
        print('\n  通道 %d  base=0x%08X' % (c, base))
        for off in range(0, STRIDE, 4):
            a = base + off
            print('    +0x%02X  0x%08X = 0x%08X' % (off, a, rd(a)))
        # 字节级看 +0x12
        print('    +0x12 (应答状态字节) = %d' % rd(base + 0x12, 1))

    print('\n%s' % ('=' * 74))
    print('2) 模拟通道 %d 的设备芯片应答：[+0x12] = 2' % ch)
    print('=' * 74)
    base = DEVTBL + ch * STRIDE
    ps.wr(base + 0x12, 2, 1)
    print('  0x%08X = %d' % (base + 0x12, rd(base + 0x12, 1)))
    # 同时把 0x200083D0 指向一个空标志字节（供握手链写状态）
    FLAG = 0x20008400
    ps.wr(FLAG, 0, 1)
    ps.wr(POLLPTR, FLAG, 4)
    print('  [0x200083D0] = 0x%08X' % rd(POLLPTR))

    print('\n%s' % ('=' * 74))
    print('3) 调握手状态机 0x08048D52(cmd=6)')
    print('=' * 74)
    ok, ret = ps.call(HSM, (6,), limit=300000)
    print('  ok=%s ret=%s' % (ok, ret))
    print('  S8A=%d S89=%d PHASE=%d' % (rd(S8A, 1), rd(S89, 1), rd(PHASE, 1)))
    raw = bytes(uc.mem_read(FIELD_BASE, 32))
    print('  字段区 index0: %s |%s|'
          % (raw.hex(' '),
             ''.join(chr(b) if 32 <= b < 127 else '.' for b in raw)))

    print('\n%s' % ('=' * 74))
    print('4) 点火：类1[+0x08]')
    print('=' * 74)
    if rd(S89, 1) == 2:
        ok2, ret2 = ps.call(CLS1_P6, (0, 0), limit=8000)
        print('  ★ ok=%s ret=%s  PHASE=%d  iris_start=%d'
              % (ok2, ret2, rd(PHASE, 1), hit['iris']))
    else:
        print('  S89=%d ≠ 2 —— 应答模型还没生效' % rd(S89, 1))

    print('\n%s' % ('=' * 74))
    print('5) 跑 300 tick：上层分派器 0x08039F0A 是否被调用')
    print('=' * 74)
    for t in range(300):
        ps.call(0x0802E154, (), limit=300)
        ps.call(0x0802E192, (), limit=300)
        ps.call(0x0802E380, (), limit=300)
    print('  上层分派器调用次数 = %d （此前一直是 0）' % hit['up'])
    print('  上层状态 = %d' % rd(0x20007E70 + 4, 1))
    print('  PHASE=%d  iris_start=%d' % (rd(PHASE, 1), hit['iris']))

    print('\nRESULT phase=%d s89=%d s8a=%d upper=%d iris=%d'
          % (rd(PHASE, 1), rd(S89, 1), rd(S8A, 1), hit['up'], hit['iris']))


if __name__ == '__main__':
    main()
