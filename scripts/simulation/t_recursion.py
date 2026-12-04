#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""t_recursion.py — 找出 0x08048D52 不返回的原因（递归 / 死循环）

【现象】
  0x08048D52 调 4000 万指令仍不返回；把 69 处空转循环全部改掉后
  （空转 164 万 → 0）**依然不返回**。⇒ 耗时在别处。

【假设】
  0x08048D52 内部 `bl 0x0802E046` → case 0 → `bl 0x08049018` →
  可能回到 0x08048D52，形成递归。

【本脚本】
  1. hook 0x08048D52 / 0x0804926D / 0x08049018 / 0x0802E046，记录调用深度
  2. 打印「深度 vs 各函数进入次数」，找出递归点
  3. 找出真正耗时的指令（按 PC 采样）

用法: python t_recursion.py
"""
import struct
from collections import Counter, defaultdict

from proto_sim import ProtoSim
from unicorn import UC_HOOK_CODE
from unicorn.arm_const import UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_LR

FW = 'fw_F051_ver03.bin'
HSM = 0x08048D52
CMD_DISP = 0x0804926D
F49018 = 0x08049018
E046 = 0x0802E046
NOPCALL = 0x0802E5B0
IRIS_START = 0x08034ED0

TRACK = [HSM, CMD_DISP, F49018, E046]


def main():
    ps = ProtoSim(FW)
    assert ps.boot(), 'boot 失败'
    uc = ps.uc

    depth = {'d': 0, 'max': 0}
    cnt = Counter()
    stack = []
    pcs = Counter()

    def on_code(u, addr, size, user):
        if addr in TRACK:
            cnt[addr] += 1
            if addr == HSM:
                depth['d'] += 1
                depth['max'] = max(depth['max'], depth['d'])
                if depth['d'] <= 3:
                    stack.append((depth['d'], u.reg_read(UC_ARM_REG_LR) & ~1,
                                  u.reg_read(UC_ARM_REG_R0)))
                else:
                    stack.append((depth['d'], 0, 0))
            elif addr == F49018:
                pass
        # PC 采样（每 1000 条采一次太贵，改为全采但只统计）
        pcs[addr] += 1

    # 只 hook 关键点，避免全 PC 采样太慢：改用小样本
    sample = {'n': 0}
    pcsamp = Counter()

    def on_code2(u, addr, size, user):
        if addr in TRACK:
            cnt[addr] += 1
            if addr == HSM:
                depth['d'] += 1
                depth['max'] = max(depth['max'], depth['d'])
                if len(stack) < 8:
                    stack.append((depth['d'], u.reg_read(UC_ARM_REG_LR) & ~1,
                                  u.reg_read(UC_ARM_REG_R0)))
        sample['n'] += 1
        if sample['n'] % 997 == 0:
            pcsamp[addr] += 1

    for a in TRACK:
        uc.hook_add(UC_HOOK_CODE, on_code2, begin=a, end=a)
    uc.hook_add(UC_HOOK_CODE, on_code2)

    ok, ret = ps.call(HSM, (6,), limit=8000)
    print('ok=%s ret=%s' % (ok, ret))
    names = {HSM: '0x08048D52 握手状态机', CMD_DISP: '0x0804926D cmd分派器',
             F49018: '0x08049018', E046: '0x0802E046 派发器'}
    print('\n各点进入次数:')
    for a, n in cnt.most_common():
        print('  %-26s ×%d' % (names.get(a, '0x%08X' % a), n))
    print('\n握手状态机最大递归深度 = %d' % depth['max'])
    print('前 8 层 (深度, LR, r0):')
    for d in stack[:8]:
        print('   depth=%d  LR=0x%08X  r0=%d' % d)

    print('\n★ PC 采样热点 (每 997 条采一次, 共 %d 样本):' % sample['n'])
    for a, n in pcsamp.most_common(25):
        print('  0x%08X  ×%d' % (a, n))


if __name__ == '__main__':
    main()
