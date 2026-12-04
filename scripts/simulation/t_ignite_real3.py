#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""t_ignite_real3.py — ★★★ 点火闭环：模拟「设备芯片应答」，握手走通 → PHASE=6

【设备访问结构（0x0803147A / 0x08031616 实证）】
  设备表基址 = 0x2000734C，每通道 0x24(36) 字节
      [表 + ch*36 + 0x12] = 应答状态，必须 == 2
      [表 + ch*36 + 0x14] = 期望值 / 已收值
  0x08031616(1,1)  = 发起一次访问（走 [表+ch*36+0x1C] 的函数指针）
  0x0803147A(1,…)  = 读一次；状态!=2 → 返回 0（没应答）

  字段写入器 0x08046A6D 内部：
      if [0x20008573] != 0 → return -1        （非"许可"态，拒绝写）
      [0x20008573] == 0 → 走取字段路径：
          bl 0x08031616(1,1)                  发起访问
          for retry in range(400):
              bl 0x0803147A(1, …)             读应答
              if 状态 != 0 → 跳出
              4000 次空转
          → 超时则返回 -1

【本脚本】
  模拟设备芯片应答：把 [0x2000734C + 0x12] 置 2（状态=已应答）
  然后走完整握手，看能否到 PHASE=6。

用法: python t_ignite_real3.py
"""
import struct

from proto_sim import ProtoSim
from unicorn import UC_HOOK_CODE

FW = 'fw_F051_ver03.bin'
DEVTBL = 0x2000734C
STRIDE = 0x24
FIELD_BASE = 0x20001E80
POLLPTR = 0x200083D0
PERMIT = 0x20008573
HSM = 0x08048D52
CLS1_P6 = 0x08033777
PHASE = 0x20008577
S89 = 0x20008589
S8A = 0x2000858A
IRIS_START = 0x08034ED0


def main():
    ps = ProtoSim(FW)
    assert ps.boot(), 'boot 失败'
    uc = ps.uc
    rd = ps.rd
    hit = {'iris': 0}

    def on_code(u, addr, size, user):
        if addr == IRIS_START:
            hit['iris'] += 1

    uc.hook_add(UC_HOOK_CODE, on_code, begin=IRIS_START, end=IRIS_START)

    print('=' * 74)
    print('设备表 0x%08X（通道 0 项）' % DEVTBL)
    print('=' * 74)
    for off in range(0, STRIDE, 4):
        a = DEVTBL + off
        print('  +0x%02X  0x%08X = 0x%08X' % (off, a, rd(a)))

    print('\n%s' % ('=' * 74))
    print('1) 模拟设备芯片应答：状态 [+0x12] = 2')
    print('=' * 74)
    ps.wr(DEVTBL + 0x12, 2, 1)
    # 同时给 [0x200083D0] 一个非 0 目标（表示已收到数据）
    FLAG = 0x20008400
    ps.wr(FLAG, 1, 1)
    ps.wr(POLLPTR, FLAG, 4)
    print('  [0x%08X] = %d' % (DEVTBL + 0x12, rd(DEVTBL + 0x12, 1)))
    print('  [0x200083D0] = 0x%08X → 字节值 %d' % (rd(POLLPTR), rd(FLAG, 1)))

    print('\n%s' % ('=' * 74))
    print('2) 调握手状态机 0x08048D52(cmd=6)')
    print('=' * 74)
    ok, ret = ps.call(HSM, (6,), limit=200000)
    print('  ok=%s ret=%s' % (ok, ret))
    print('  S8A=%d S89=%d PHASE=%d' % (rd(S8A, 1), rd(S89, 1), rd(PHASE, 1)))
    raw = bytes(uc.mem_read(FIELD_BASE, 32))
    print('  字段区 index0: %s |%s|'
          % (raw.hex(' '),
             ''.join(chr(b) if 32 <= b < 127 else '.' for b in raw)))

    if rd(S89, 1) == 2:
        print('\n%s' % ('=' * 74))
        print('3) ★ S89==2 → 调 类1[+0x08] 点火')
        print('=' * 74)
        ok2, ret2 = ps.call(CLS1_P6, (0, 0), limit=8000)
        print('  ok=%s ret=%s  PHASE=%d  iris_start命中=%d'
              % (ok2, ret2, rd(PHASE, 1), hit['iris']))

        up = {'n': 0}

        def on_up(u, addr, size, user):
            if addr == 0x08039F0A:
                up['n'] += 1

        uc.hook_add(UC_HOOK_CODE, on_up, begin=0x08039F0A, end=0x08039F0A)
        print('\n4) 跑 200 tick：上层分派器是否被调用')
        for t in range(200):
            ps.call(0x0802E154, (), limit=300)
            ps.call(0x0802E192, (), limit=300)
            ps.call(0x0802E380, (), limit=300)
        print('  上层分派器调用次数 = %d （此前一直 0）' % up['n'])
        print('  上层状态 = %d' % rd(0x20007E70 + 4, 1))
    else:
        print('\n  S89=%d ≠ 2' % rd(S89, 1))

    print('\nRESULT phase=%d s89=%d s8a=%d iris=%d'
          % (rd(PHASE, 1), rd(S89, 1), rd(S8A, 1), hit['iris']))


if __name__ == '__main__':
    main()
