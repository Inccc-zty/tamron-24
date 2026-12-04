#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
iris_sim.py — 光圈步进公式链静态仿真器
用法: python iris_sim.py [距离] [倍率1-5]

已验证公式 (每步都有反汇编字节证据, 见 纯静态续进报告_2026-10-17.md):
  step    = |距离| × mult[+2]                        @0x08038BF6
  new_pos = base ± step, 钳位 [0, 0xFFFF]            @0x08037AA6-0x08037AC8
  mult[+2] = clamp(((A×B+0x80)>>8 [+blend]), 1, 5)   @0x080351BA
  执行器 0x0804970A: 一次调用 = 一个命令包(一趟);
     目标位钳到 [limit+300, limit-300] (@0x0804975A/0x0804976A);
     命令包 +0xC = 0x40 速度参数 (@0x0804973A);
     下发后轮询 tick 直到 elapsed >= 3 (@0x080497C4)
  热机闸门 2001 tick (2.001s) @0x08039E54

★ 本轮重要修正 (取代旧"每步3ms"说法):
  3 tick 等待是【每趟/每个命令包】的趟间沉淀, 不是每个微步!
  执行器把目标位置交给电机驱动硬件执行, MCU 只等 3ms 就发下一趟。
  ⇒ 方案A (3→1) 收益 = 趟间延迟 3×; 总移动时间还取决于趟数和
     电机物理行程时间(后者静态不可知, 必须实测)。

已知未知 (诚实标注):
  * 距离字段 [move_desc+0] 由 0x802B/0x802C 驱动区填入(每趟分量),
    拆分逻辑未完全静态化 → 趟数不可静态预测, 单趟公式完全确定
  * mult 运行时数值 = f(device[0].get(0xEE000C28), 斜坡表0x804C468)
"""
import sys

# ---- 已验证常量 (flash 表 0x804D03C + 反汇编) ----
LIMIT_LO = 0x3AB3      # 15027  表+0x68 → iris_state+0x20
LIMIT_HI = 0x5E98      # 24216  表+0x6C → iris_state+0x22
CLAMP = 0x4000         # 16384  表+0x70
HOME = 0x4468          # 17512  表+0x74
STEP_BASE = 0x42       # 66     表+0x7A → iris_state+0x2E → move_desc+0xC
MARGIN = 0x12C         # 300    执行器目标位钳制边距
SPEED_PARAM = 0x40     # 64     执行器命令包 +0xC
TRAVEL = LIMIT_HI - LIMIT_LO
TICK_MS = 1.0          # LOAD = freq/1000 (已证实)
WAIT_TICKS = 3         # 0x080497C4 原值; 方案A补丁 = 1
WARMUP_TICKS = 2001    # 0x08039E54


def step_len(distance, mult):
    """0x08038BF6: step = |距离| × mult, 16 位截断"""
    return (abs(distance) * mult) & 0xFFFF


def clamp_target(target):
    """0x08049750-0x08049772: 执行器对目标位的钳制"""
    if target < LIMIT_LO:
        return LIMIT_LO + MARGIN
    if target > LIMIT_HI:
        return LIMIT_HI - MARGIN
    return target


def main():
    dist = int(sys.argv[1]) if len(sys.argv) > 1 else 66
    mult = int(sys.argv[2]) if len(sys.argv) > 2 else 1
    mult = max(1, min(5, mult))    # 双钳位 1..5

    print('=' * 68)
    print('光圈步进公式链仿真 — 输入: 每趟距离=%d, 倍率=%d' % (dist, mult))
    print('=' * 68)
    s = step_len(dist, mult)
    print()
    print('【单趟公式链】')
    print('  步长 = |%d| × %d = %d 步' % (dist, mult, s))
    print('  趟间沉淀 = %d tick = %g ms  (0x080497C4, 每趟一次!)'
          % (WAIT_TICKS, WAIT_TICKS * TICK_MS))
    print('  执行器目标位钳制: [%d, %d] (限位±%d)' % (LIMIT_LO + MARGIN, LIMIT_HI - MARGIN, MARGIN))
    print()
    print('【全行程模型】 (总距离 %d 步)' % TRAVEL)
    trips = -(-TRAVEL // s) if s else 0
    print('  若每趟距离=%d, 倍率=%d ⇒ 需 %d 趟' % (dist, mult, trips))
    print('  趟间沉淀总计: 原版 %.0f ms → 方案A补丁后 %.0f ms'
          % (trips * WAIT_TICKS * TICK_MS, trips * 1 * TICK_MS))
    print('  (未计电机物理行程时间 — 静态不可知, 必须实测)')
    print()
    print('【机械参数】 (flash 表 0x804D03C)')
    print('  行程 %d..%d (%d 步) | 钳位 %d | home %d | 步长基准 %d | 速度参数 %d'
          % (LIMIT_LO, LIMIT_HI, TRAVEL, CLAMP, HOME, STEP_BASE, SPEED_PARAM))
    print()
    print('【倍率-趟数-沉淀总时间对照】 (每趟距离=66, 全行程9189步)')
    print('  ┌──────┬───────────┬──────────┬──────────────┬──────────────┐')
    print('  │ 倍率 │ 每趟步长  │ 趟数     │ 原版沉淀     │ 补丁后沉淀   │')
    print('  ├──────┼───────────┼──────────┼──────────────┼──────────────┤')
    for m in [1, 2, 3, 4, 5]:
        sm = step_len(dist, m)
        tp = -(-TRAVEL // sm)
        print('  │ %d    │ %9d │ %8d │ %10.0f ms │ %10.0f ms │'
              % (m, sm, tp, tp * WAIT_TICKS * TICK_MS, tp * 1 * TICK_MS))
    print('  └──────┴───────────┴──────────┴──────────────┴──────────────┘')
    print()
    print('【已知未知】')
    print('  * 实际每趟距离由 0x802B/0x802C 驱动区填入的命令包决定,')
    print('    拆分逻辑未完全静态化 — 硬件实测首要目标 (watchpoint 0x200080DA)')
    print('  * 倍率运行时数值需实测; 热机闸门 %.3fs 内全速'
          % (WARMUP_TICKS * TICK_MS / 1000))


if __name__ == '__main__':
    main()
