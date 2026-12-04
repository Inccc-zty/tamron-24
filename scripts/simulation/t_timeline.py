#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""t_timeline.py — 真实时间轴基建修复验证 (对应计划 9 步骤 + 12 判据)

验证目标:
  V1 死锁消失 (stop_reason==max_cycles, PC 不是 0x080497A2)
  V2 vtick 与固件可见 TICK_VAR 一致 (Python 只读)
  V3 双重计数已消除 (MEM[0x200084F8] == 交付次数 N, 不是 2N)
  V4 第二计数器同步 / 饱和语义
  V5 tick 时刻对齐 ((cycles_N - cycles_0)/N ≈ tick_insn, 偏差≤1 指令)
  V6 异常返回正确 (每次异常 MSP 零漂移, 连续 100 次)
  V7 无嵌套破坏 (in_exc 终态 False)
  V8 无栈下溢 (无 0x1FFFxxxx 按需映射)
  V9 pack 目标变化 (预期不达标: 机身应答模型缺失)
  V10 上层状态机推进 (预期不达标: 同上)
  H0 每拍指令成本 / 每拍真实耗时 测量

用法: python t_timeline.py [--cycles N] [--chunk N] [--budget N]
"""
import argparse
import struct
import sys

import lens_sim as L
from unicorn import *
from unicorn.arm_const import *

FW = 'fw_F051_ver03.bin'

# 捕获 lens_sim 的日志以便检查栈下溢征兆
_LOGS = []


def _capture_log(*a):
    s = ' '.join(str(x) for x in a)
    _LOGS.append(s)
    print(s, flush=True)


class TLSim(L.LensSim):
    """在 _deliver_tick 前后记录 MSP, 验证异常返回零漂移 (V6)。"""

    def __init__(self, *a, **k):
        super().__init__(*a, **k)
        self.msp_drift = []
        self.exc_count = 0

    def _deliver_tick(self):
        msp_before = self.uc.reg_read(UC_ARM_REG_MSP)
        super()._deliver_tick()
        msp_after = self.uc.reg_read(UC_ARM_REG_MSP)
        self.msp_drift.append(msp_after - msp_before)
        self.exc_count += 1


def rd(uc, a, n=4):
    try:
        return int.from_bytes(uc.mem_read(a, n), 'little')
    except UcError:
        return -1


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--cycles', type=int, default=3_000_000)
    ap.add_argument('--chunk', type=int, default=2000)
    ap.add_argument('--budget', type=int, default=6000)
    args = ap.parse_args()

    # 重定向日志以检查栈下溢
    old_log = L.log
    L.log = _capture_log

    sim = TLSim(FW, tick_insn=72000, isr_budget=args.budget,
                chunk=args.chunk, verbose=True)
    stop = sim.run(max_cycles=args.cycles)

    L.log = old_log

    print('\n' + '=' * 72)
    print('验证结果')
    print('=' * 72)

    tick_mem = rd(sim.uc, L.TICK_VAR)
    tick2_mem = rd(sim.uc, L.TICK2_VAR)
    pc = sim.uc.reg_read(UC_ARM_REG_PC)

    # ---- V1 死锁消失 ----
    v1 = (stop == 'max_cycles') and (sim.halted_at is None) and (pc != 0x080497A2)
    print('V1 死锁消失        : %s  (stop=%s halted=%s PC=0x%08X)'
          % ('PASS' if v1 else 'FAIL', stop, sim.halted_at, pc))

    # ---- V2 vtick 一致 ----
    v2 = (tick_mem == sim.vtick)
    print('V2 vtick==MEM      : %s  (MEM=0x%08X sim.vtick=%d)'
          % ('PASS' if v2 else 'FAIL', tick_mem, sim.vtick))

    # ---- V3 双重计数消除 ----
    # 交付 N 次, 每次 ISR +1, Python 不写 -> MEM 必须等于交付次数 (不是 2N)
    v3 = (tick_mem == sim.tick_delivered)
    print('V3 无双重计数      : %s  (MEM=0x%08X 交付=%d 2×交付=%d)'
          % ('PASS' if v3 else 'FAIL', tick_mem, sim.tick_delivered,
             2 * sim.tick_delivered))

    # ---- V4 第二计数器 / 饱和 ----
    # 饱和计数器与主计数器同步 (未饱和时 == tick); 单独测饱和: 预置 0xFFFFFFFF 后跑 1 拍不变
    v4a = (tick2_mem == tick_mem) or (tick2_mem == 0xFFFFFFFF)
    # 饱和测试: 重新交付一拍, 预置 0xFFFFFFFF
    # ★ 注意: 饱和自测会再追加一条 tick_log, 必须用完即还原, 否则 V5 会把它当成
    #   一个 48000 指令的异常间隔而误判 (实测"最大偏差=24000"即源于此)。
    sat_ok = True
    try:
        _saved_log = list(sim.tick_log)
        sim.uc.mem_write(L.TICK2_VAR, struct.pack('<I', 0xFFFFFFFF))
        m_before = rd(sim.uc, L.TICK2_VAR)
        sim._deliver_tick()
        m_after = rd(sim.uc, L.TICK2_VAR)
        sat_ok = (m_before == 0xFFFFFFFF and m_after == 0xFFFFFFFF)
        sim.tick_log = _saved_log
    except Exception as e:
        sat_ok = False
        print('   [V4 饱和测试异常] %s' % e)
    v4 = v4a and sat_ok
    print('V4 第二计数器/饱和 : %s  (TICK2=0x%08X TICK=0x%08X 饱和保持=%s)'
          % ('PASS' if v4 else 'FAIL', tick2_mem, tick_mem, sat_ok))

    # ---- V5 tick 时刻对齐 ----
    lg = sim.tick_log
    v5 = False
    spacing_maxerr = -1
    if len(lg) >= 2:
        deltas = [lg[i + 1][1] - lg[i][1] for i in range(len(lg) - 1)]
        if deltas:
            spacing_maxerr = max(abs(d - sim.tick_insn) for d in deltas)
            v5 = spacing_maxerr <= 1
    print('V5 tick 对齐        : %s  (样本=%d 期望间隔=%d 最大偏差=%d)'
          % ('PASS' if v5 else 'FAIL', len(lg), sim.tick_insn, spacing_maxerr))

    # ---- V6 异常返回 MSP 零漂移 ----
    if sim.msp_drift:
        max_drift = max(abs(d) for d in sim.msp_drift)
        v6 = (max_drift == 0)
    else:
        max_drift = -1
        v6 = False
    print('V6 异常返回 MSP零漂 : %s  (异常次数=%d 最大漂移=%d)'
          % ('PASS' if v6 else 'FAIL', sim.exc_count, max_drift))

    # ---- V7 无嵌套破坏 ----
    v7 = (sim.in_exc is False)
    print('V7 终态 in_exc=False: %s  (in_exc=%s)' % ('PASS' if v7 else 'FAIL', sim.in_exc))

    # ---- V8 无栈下溢 (ISR 深栈落在 0x1FFxxxx 系统存储区, 主栈不使用此段) ----
    underflow = [l for l in _LOGS if '0x1FF' in l and '按需映射' in l]
    v8 = (len(underflow) == 0)
    print('V8 无栈下溢        : %s  (0x1FFxxxx 映射日志=%d 条)'
          % ('PASS' if v8 else 'FAIL', len(underflow)))
    for l in underflow[:5]:
        print('     %s' % l)

    # ---- V9 / V10 上层状态 (预期不达标, 机身应答模型缺失) ----
    v9 = len(sim.moves) >= 2 and len(set(m['target'] for m in sim.moves)) > 1
    print('V9 pack 目标变化    : %s (预期不达标)  moves=%d 目标集=%s'
          % ('PASS' if v9 else 'FAIL(预期)', len(sim.moves),
             sorted(set(m['target'] for m in sim.moves))))
    v10 = False  # 上层状态机推进需在仿真外观测; 此处仅标注
    print('V10 上层状态机推进  : %s (预期不达标: 机身应答模型缺失)' % 'FAIL(预期)')

    # ---- H0 每拍指令成本 / 真实耗时 ----
    print('\n' + '-' * 72)
    print('H0 拍长测量 (真实时间轴)')
    print('-' * 72)
    if len(lg) >= 2:
        cyc = [lg[i + 1][1] - lg[i][1] for i in range(len(lg) - 1)]
        tus = [lg[i + 1][2] - lg[i][2] for i in range(len(lg) - 1)]
        avg_cyc = sum(cyc) / len(cyc)
        avg_tus = sum(tus) / len(tus)
        print('  采样 tick 数      : %d' % len(lg))
        print('  平均每拍指令数    : %.1f' % avg_cyc)
        print('  平均每拍真实耗时  : %.3f ms (理论 1.000 ms)' % (avg_tus / 1000.0))
        print('  每拍指令/1ms能力  : %.2f 倍 (72MHz 下 1ms=72000 指令)'
              % (avg_cyc / 72000.0))
        # 给出首尾样本
        print('  首样本 cycles=%-9d vtime=%.1fus' % (lg[0][1], lg[0][2]))
        print('  末样本 cycles=%-9d vtime=%.1fus' % (lg[-1][1], lg[-1][2]))
    else:
        print('  tick 样本不足 (%d), 无法测量' % len(lg))

    print('\n' + '=' * 72)
    passed = sum(1 for x in (v1, v2, v3, v4, v5, v6, v7, v8) if x)
    print('机制判据 V1-V8: %d/8 通过' % passed)
    print('(V9/V10 预期不达标, 因机身命令应答模型缺失, 属下一立项)')
    print('=' * 72)
    return 0 if passed == 8 else 1


if __name__ == '__main__':
    sys.exit(main())
