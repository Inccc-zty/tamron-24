#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""t_polltotal.py — 统计「轮询忙等」族在 boot 期间的总耗时

【本轮已实证的机理】
  固件里有一族「带超时的重试轮询」函数，模板：
      for retry in range(0x190=400):          # 外层
          r = read_hw_or_status()
          if r != 0: return OK
          for j in range(0x3E8=1000):         # 中层
              for k in range(4):              # 内层
                  bl 0x0802E5B0               # nop;bx lr —— 纯空转
      return -1                               # 超时
  ⇒ 每次重试之间固定烧掉 4000 次空转（约 7.2 ms @72MHz），
    最多 400 次 → 单个轮询函数最坏 160 万次空转 ≈ 2.9 s。

  代表地址：
      0x0804689A  轮询 0x20008573（非0即成功）
      0x08046901  轮询 0x200083D0
      0x08046A90  轮询 0x200083D0（超时返回 -1）

【本脚本】
  1. 逐个直接调用这族轮询函数（参数取 RAM 里的值），测单次耗时
  2. 统计它们在 boot 后 200 tick 内是否被调用
  3. 给出「哪些常量可改」清单

用法: python t_polltotal.py
"""
import struct
import time
from collections import Counter

from proto_sim import ProtoSim
from unicorn import UC_HOOK_CODE

FW = 'fw_F051_ver03.bin'
NOPCALL = 0x0802E5B0
POLLERS = [0x0804689A, 0x08046901, 0x08046A90, 0x08046A20]

# 轮询上限常量（可改的软件常量）
LIMITS = {
    0x080468A6: ('外层 r7', 0x190),
    0x08046962: ('外层 sl', 0x190),
    0x08046AC0: ('外层 sl', 0x190),
    0x08046A50: ('外层 sl', 0x190),
    0x08046ADE: ('中层', 0x3E8),
    0x08046AE2: ('中层 bhs', 0x3E8),
    0x08046A26: ('中层', 0x3E8),
}


def main():
    ps = ProtoSim(FW)
    assert ps.boot(), 'boot 失败'
    uc = ps.uc
    cnt = {'nop': 0}

    def on_code(u, addr, size, user):
        if addr == NOPCALL:
            cnt['nop'] += 1

    uc.hook_add(UC_HOOK_CODE, on_code, begin=NOPCALL, end=NOPCALL)

    print('=' * 74)
    print('1) 逐个调用轮询函数（看单次最坏耗时）')
    print('=' * 74)
    for fn in POLLERS:
        cnt['nop'] = 0
        c0 = ps.sim.cycles
        t0 = time.time()
        ok, ret = ps.call(fn, (0, 0), limit=12000)
        dt = time.time() - t0
        ins = ps.sim.cycles - c0
        print('  0x%08X: ok=%-5s ret=%-8s 空转=%-9d 指令=%-10d 耗时=%.2fs'
              % (fn, ok, ret, cnt['nop'], ins, dt))
        if cnt['nop']:
            print('             → @72MHz ≈ %.0f ms'
                  % (cnt['nop'] * 13.0 / 72000000.0 * 1000))

    print('\n%s' % ('=' * 74))
    print('1b) 条件不满足时的最坏耗时（把被轮询的标志清零）')
    print('=' * 74)
    # 0x0804689A 轮询 [0x20008573]；0x08046901/0x08046A90 轮询 [0x200083D0]
    CASES = [
        (0x0804689A, 0x20008573, '轮询 0x20008573'),
        (0x08046901, 0x200083D0, '轮询 0x200083D0'),
        (0x08046A90, 0x200083D0, '轮询 0x200083D0 (超时返回-1)'),
    ]
    for fn, flag, desc in CASES:
        ps3 = ProtoSim(FW)
        assert ps3.boot(), 'boot 失败'
        c3 = {'nop': 0}

        def on_code3(u, addr, size, user, c3=c3):
            if addr == NOPCALL:
                c3['nop'] += 1

        ps3.uc.hook_add(UC_HOOK_CODE, on_code3, begin=NOPCALL, end=NOPCALL)
        ps3.wr(flag, 0, 1)          # 清零标志 → 强制走满超时路径
        c0 = ps3.sim.cycles
        t0 = time.time()
        ok, ret = ps3.call(fn, (0, 0), limit=60000)
        dt = time.time() - t0
        ins = ps3.sim.cycles - c0
        ms = c3['nop'] * 13.0 / 72000000.0 * 1000
        print('  0x%08X %-26s ok=%-5s ret=%-8s 空转=%-9d 指令=%-9d %.2fs'
              % (fn, desc, ok, ret, c3['nop'], ins, dt))
        print('       → @72MHz 空转占 %.0f ms' % ms)

    print('\n%s' % ('=' * 74))
    print('2) boot 后 200 tick 内这些轮询是否被调用')
    print('=' * 74)
    ps2 = ProtoSim(FW)
    assert ps2.boot(), 'boot 失败'
    hit = Counter()

    def on_code2(u, addr, size, user):
        if addr in POLLERS:
            hit[addr] += 1

    for a in POLLERS:
        ps2.uc.hook_add(UC_HOOK_CODE, on_code2, begin=a, end=a)
    for t in range(200):
        ps2.call(0x0802E154, (), limit=300)
        ps2.call(0x0802E192, (), limit=300)
        ps2.call(0x0802E380, (), limit=300)
    print('  命中:', {('0x%08X' % k): v for k, v in hit.items()} or '无')

    print('\n%s' % ('=' * 74))
    print('3) ★ 可改的软件常量清单（提速候选）')
    print('=' * 74)
    print('  %-12s %-10s %-10s %s' % ('地址', '含义', '现值', '影响'))
    for a, (name, v) in sorted(LIMITS.items()):
        print('  0x%08X  %-10s %-10d 每次重试少等 %.1f ms'
              % (a, name, v, 1000 * 4 * 13.0 / 72000000.0 * 1000))


if __name__ == '__main__':
    main()
