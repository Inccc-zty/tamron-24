#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""t_boot_cost.py — 量化「握手状态机空转」在开机总时间里的占比

【发现】
  0x08048D52（握手状态机）内含纯空转循环：
     for i in range(10): for j in range(1000): for k in range(4): bl 0x0802E5B0
  0x0802E5B0 = nop; bx lr  → 空函数，纯软件忙等。
  实测一次调用 = 164 万次空转。

【本脚本】
  1. 分别测「boot 全程」与「握手状态机一次调用」的指令数与估算时间
  2. 估算 72MHz 下的真实毫秒数
  3. 给出「把这 164 万次空转砍掉能省多少开机时间」的量化结论

用法: python t_boot_cost.py
"""
import struct
import time

import lens_sim as L
from proto_sim import ProtoSim
from unicorn import *
from unicorn.arm_const import *

FW = 'fw_F051_ver03.bin'
HSM = 0x08048D52
NOPCALL = 0x0802E5B0
SAFE = 0x0802E41C
CPU_HZ = 72000000.0


def instr_of(ps):
    """仿真器累计执行的指令数（用 sim.cycles 近似）"""
    return ps.sim.cycles


def main():
    # --- 1) boot 全程指令数 ---
    ps = ProtoSim(FW)
    assert ps.boot(), 'boot 失败'
    boot_cycles = ps.sim.cycles
    print('boot 全程: %d 个"周期单位"(仿真器计数)' % boot_cycles)

    # --- 2) 握手状态机一次调用的指令数 ---
    ps2 = ProtoSim(FW)
    assert ps2.boot(), 'boot 失败'
    c0 = ps2.sim.cycles
    nop = {'n': 0}

    def on_code(u, addr, size, user):
        if addr == NOPCALL:
            nop['n'] += 1

    ps2.uc.hook_add(UC_HOOK_CODE, on_code, begin=NOPCALL, end=NOPCALL)
    ok, ret = ps2.call(HSM, (6,), limit=40000)
    c1 = ps2.sim.cycles
    print('握手状态机一次调用: 指令数=%d  空转次数=%d  ok=%s'
          % (c1 - c0, nop['n'], ok))

    # 精确统计空转指令成本：
    # 循环体: ldr r0,[sp]; cmp; bhs; ldr; str; ldr; cmp; bhs; bl nop; ldr; adds; str; b
    # ≈ 13 指令/次（含 bl+ret = 2）
    per = 13.0
    t_hsm_ms = nop['n'] * per / CPU_HZ * 1000.0
    print('\n估算: 空转 %d 次 × %.0f 指令 = %.0f 指令' % (nop['n'], per,
                                                    nop['n'] * per))
    print('      @72MHz ≈ %.1f ms' % t_hsm_ms)

    # --- 3) 上层分派器首次被调的时间（真机「开机慢」的可观测指标）---
    print('\n--- boot 后 200 tick 内上层分派器 0x08039F0A 调用次数 ---')
    ps3 = ProtoSim(FW)
    assert ps3.boot(), 'boot 失败'
    n = {'up': 0}

    def on_code2(u, addr, size, user):
        if addr == 0x08039F0A:
            n['up'] += 1

    ps3.uc.hook_add(UC_HOOK_CODE, on_code2, begin=0x08039F0A, end=0x08039F0A)
    for t in range(200):
        ps3.call(0x0802E154, (), limit=300)
        ps3.call(0x0802E192, (), limit=300)
        ps3.call(0x0802E380, (), limit=300)
    print('  上层分派器调用次数 = %d  （记忆记载：boot 后 111ms 内为 0 次）'
          % n['up'])

    print('\nRESULT boot_cycles=%d hsm_cycles=%d nop=%d hsm_ms=%.1f upper=%d'
          % (boot_cycles, c1 - c0, nop['n'], t_hsm_ms, n['up']))


if __name__ == '__main__':
    main()
