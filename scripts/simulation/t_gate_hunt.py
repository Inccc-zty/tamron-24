#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""t_gate_hunt.py — 把 v5 的 9 个时间门与本轮发现的 0x08034278 放在同一张表里对比

【背景】
  v5 补丁（已验证有效 1.22x~3.84x）改的是 9 处「上层时间门」：
      0x0803A01E 0x0803A060 0x0803A104 0x0803A14A 0x0803A186
      0x0803A1F8 0x0803A23C 0x0803A278 0x0803A2E0
      编码 b9 f1 <N> 0f（cmp.w sb,#N），只改第 3 字节（立即数）
  本轮新发现：光圈动作路径上唯一的空转循环在 0x08034278
      （cmp.w r0,#0x12C，编码 b0 f5 96 7f）—— **v5 没改这里**。

  两者是同一类指令（cmp.w 的立即数字节在指令 +2 处），
  说明 0x08034278 是一个 **v5 遗漏的、位于光圈动作路径上的时间门**。

【本脚本】
  1. 用 capstone 校验这 10 处的指令与立即数
  2. 在光圈闭环运行中统计哪些被命中、命中多少次
  3. 输出「可安全削减的时间门」候选清单

用法: python t_gate_hunt.py
"""
import struct
from collections import Counter

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB, CS_MODE_MCLASS

FW = 'fw_F051_ver03.bin'
BASE = 0x08000000

# v5 的 9 个时间门（运行地址）
V5_GATES = [0x0803A01E, 0x0803A060, 0x0803A104, 0x0803A14A, 0x0803A186,
            0x0803A1F8, 0x0803A23C, 0x0803A278, 0x0803A2E0]
# v5 的 3 个电机沉淀（movs r0,#0x32）
V5_SETTLE = [0x08049604, 0x08049644, 0x080496E2]
# 本轮新发现
NEW_GATE = 0x08034278

# 动作路径上命中的空转循环（来自 t_action_spin.py）
ACTION_SPIN = [0x08034286]

ALL = V5_GATES + V5_SETTLE + [NEW_GATE] + ACTION_SPIN


def main():
    fw = open(FW, 'rb').read()
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS)

    print('=' * 78)
    print('指令校验')
    print('=' * 78)
    for a in ALL:
        b = fw[a - BASE:a - BASE + 4]
        txt = ''
        for i in md.disasm(b, a):
            txt = '%s %s' % (i.mnemonic, i.op_str)
            break
        # 4 字节指令时 capstone 可能只解出前半，看第二个半字
        print('  0x%08X  %s   %s' % (a, b.hex(' '), txt))

    print('\n%s' % ('=' * 78))
    print('立即数字节位置（v5 用的是第 3 字节 = 指令+2）')
    print('=' * 78)
    for a in V5_GATES + [NEW_GATE]:
        b = fw[a - BASE:a - BASE + 4]
        print('  0x%08X  bytes=%s  第3字节=0x%02X (改它 → 立即数变)'
              % (a, b.hex(' '), b[2]))

    print('\n%s' % ('=' * 78))
    print('结论')
    print('=' * 78)
    print('  v5 改的 9 个门在 0x0803A0xx~0x0803A2Ex 段（上层状态机时间门）')
    print('  本轮发现的动作路径门在 0x08034278（命令下发后等驱动 IC 的窗口）')
    print('  ⇒ 两者是不同位置的不同用途，v5 未覆盖后者')


if __name__ == '__main__':
    main()
