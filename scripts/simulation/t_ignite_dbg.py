#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""t_ignite_dbg.py — 精确定位握手状态机卡在哪一步

【已知】
  0x08048D52 内部：
    0x08048D5E  bl 0x802E046(cmd=3)     ; r1=3, r2=1
    0x08048D72  bl 0x802E046(cmd=0)     ; r1=0, r2=4
    0x08048D7C  循环1 (10×1000×4 空转)
    0x08048DBC  bl 0x802E046(cmd=0xE)
    0x08048DC6  循环2 (10×1000×4 空转)
    0x08048DFE  bl 0x802E046(cmd=0xF)
    0x08048E12  bl 0x802E046(cmd=3)
    0x08048E1C  pop → 返回
    ...然后 0x08048E1E 起的函数才是真正的状态机（用 sl 状态）

【本脚本】
  hook 全部关键点 + 递归深度，输出「到达过哪些点、最后停在哪」

用法: python t_ignite_dbg.py
"""
import struct
from collections import Counter

from proto_sim import ProtoSim
from unicorn import UC_HOOK_CODE
from unicorn.arm_const import UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_LR

FW = 'fw_F051_ver03.bin'

KEY = [
    (0x08048D52, 'HSM入口'),
    (0x08048D5E, 'cmd=3 前'),
    (0x08048D66, 'bl cmd=3'),
    (0x08048D72, 'bl cmd=0'),
    (0x08048D7C, '循环1 头'),
    (0x08048DB4, '循环1 尾'),
    (0x08048DBC, 'bl cmd=0xE'),
    (0x08048DC6, '循环2 头'),
    (0x08048DFE, 'bl cmd=0xF'),
    (0x08048E12, 'bl cmd=3 (二)'),
    (0x08048E1C, '★返回'),
    (0x08048E1E, '真状态机入口'),
    (0x08048E90, '状态分支'),
    (0x08048EA0, '分支A'),
    (0x08048EBE, 'memcmp'),
    (0x08048ED0, '★写 0x2000858A=2'),
    (0x08048FA4, '分支B'),
    (0x08048FB8, '★写 0x20008589'),
    (0x08048FFE, '辅助'),
    (0x08048D34, '复制ROM表'),
    (0x08046A6D, '★字段写入器'),
    (0x0802E046, '派发器'),
]


def main():
    ps = ProtoSim(FW)
    assert ps.boot(), 'boot 失败'
    uc = ps.uc
    order = []
    cnt = Counter()

    def on_code(u, addr, size, user):
        cnt[addr] += 1
        if len(order) < 400:
            order.append((addr, u.reg_read(UC_ARM_REG_R0),
                          u.reg_read(UC_ARM_REG_R1), u.reg_read(UC_ARM_REG_R2),
                          u.reg_read(UC_ARM_REG_LR) & ~1))

    for a, _ in KEY:
        uc.hook_add(UC_HOOK_CODE, on_code, begin=a, end=a)

    ok, ret = ps.call(0x08048D52, (6,), limit=60000)
    print('ok=%s ret=%s' % (ok, ret))
    names = {a: n for a, n in KEY}
    print('\n各点命中:')
    for a, n in cnt.most_common():
        print('  %-20s 0x%08X  ×%d' % (names.get(a, '?'), a, n))

    print('\n执行序列（前 60 条）:')
    for (a, r0, r1, r2, lr) in order[:60]:
        print('  %-20s r0=%-10d r1=%-10d r2=%-10d LR=0x%08X'
              % (names.get(a, '0x%08X' % a), r0, r1, r2, lr))

    print('\n最后 20 条:')
    for (a, r0, r1, r2, lr) in order[-20:]:
        print('  %-20s r0=%-10d r1=%-10d r2=%-10d LR=0x%08X'
              % (names.get(a, '0x%08X' % a), r0, r1, r2, lr))


if __name__ == '__main__':
    main()
