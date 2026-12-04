#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""t_cls1slots.py — 定位 class1 槽表里「每 tick 最重」的那个槽

【结构（本轮实测）】
  0x0802E35C = class1 槽表派发器（每 tick 由 SYSTICK 0x0802E154 调用）：
      for r4 in 0..15:
          if slot[r4].state == 1:      ← [槽 + 0x04] == 1
              blx *slot[r4].func        ← [槽 + 0x00] 解引用后 blx
      槽表基址 = 0x20007674，每槽 8 字节
  ⇒ 每 tick 的全部开销 = 这 16 个槽里 state==1 的那些函数之和。

  实测（t_tickcost.py）：SYSTICK 占 99.1%，每次 30 万指令 ⇒
  某个槽的函数极重。

【本脚本】
  1. dump class1 槽表（16 槽）：函数指针 + state
  2. 分别直接调用每个槽的函数，测各自指令数
  3. 找出最重的槽，并反汇编它的函数

用法: python t_cls1slots.py
"""
import struct
from collections import Counter

from proto_sim import ProtoSim
from unicorn import UC_HOOK_CODE

FW = 'fw_F051_ver03.bin'
CLS1_SLOTS = 0x20007674
NSLOT = 16
SAFE = 0x0802E41C
IRIS_START = 0x08034ED0


def main():
    ps = ProtoSim(FW)
    assert ps.boot(), 'boot 失败'
    uc = ps.uc
    rd = ps.rd

    print('=' * 76)
    print('class1 槽表 0x%08X（每槽 8 字节，16 槽）' % CLS1_SLOTS)
    print('=' * 76)
    rows = []
    for i in range(NSLOT):
        a = CLS1_SLOTS + i * 8
        fnptr = rd(a)
        state = rd(a + 4, 1)
        fn = rd(fnptr) if 0x20000000 <= fnptr < 0x20010000 else 0
        rows.append((i, a, fnptr, fn, state))
        print('  槽%-2d @0x%08X  obj=0x%08X  func=0x%08X  state=%d'
              % (i, a, fnptr, fn, state))

    print('\n' + '=' * 76)
    print('逐槽计时（直接调用 func，测指令数）')
    print('=' * 76)
    results = []
    for (i, a, fnptr, fn, state) in rows:
        if fn == 0 or not (0x08000000 <= fn < 0x08060000):
            continue
        c0 = ps.sim.cycles
        ok, ret = ps.call(fn, (0, 0), limit=6000)
        ins = ps.sim.cycles - c0
        results.append((i, fn, state, ins, ok, ret))
        print('  槽%-2d func=0x%08X state=%d  指令=%-10d ok=%-5s ret=%s'
              % (i, fn, state, ins, ok, ret))

    results.sort(key=lambda x: -x[3])
    print('\n' + '=' * 76)
    print('★ 按指令数排序')
    print('=' * 76)
    for (i, fn, state, ins, ok, ret) in results[:8]:
        print('  槽%-2d func=0x%08X  state=%d  指令=%d' % (i, fn, state, ins))

    if results:
        top = results[0]
        print('\n最重的是 槽%d @0x%08X，函数 0x%08X' % (top[0], top[1], top[1]))
        print('反汇编:')
        import subprocess
        import sys
        subprocess.run([sys.executable, 'pyldis.py', '%08X' % top[1], '30'],
                       cwd='.')


if __name__ == '__main__':
    main()
