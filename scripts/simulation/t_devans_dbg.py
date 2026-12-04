#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""t_devans_dbg.py — 带设备应答模型，精确追踪握手状态机走过的每一步

【进展】
  修了通道号（0x08046ACA 的 bl 0x0803147A 传 r0=1 = 通道 1）
  → 握手状态机 0x08048D52 现在能正常返回（ok=True ret=0）！
  但 0x2000858A 仍是 0 → 没走到 memcmp 那一步。

【本脚本】hook 全流程 + 关键 RAM 变化，输出「走过的分支」与「状态变化」。
"""
import struct

from proto_sim import ProtoSim
from unicorn import UC_HOOK_CODE
from unicorn.arm_const import UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2

FW = 'fw_F051_ver03.bin'
DEVTBL = 0x2000734C
STRIDE = 0x24
CH = 1

KEY = [
    (0x08048D52, 'HSM入口'),
    (0x08048D34, '复制ROM表'),
    (0x08048D5E, 'cmd=3'),
    (0x08048D72, 'cmd=0'),
    (0x08048DB4, '循环1尾'),
    (0x08048DBC, 'cmd=0xE'),
    (0x08048DFE, 'cmd=0xF'),
    (0x08048E12, 'cmd=3(二)'),
    (0x08048E1C, '★HSM返回'),
    (0x08048E1E, '真状态机入口'),
    (0x08048E90, '状态分支'),
    (0x08048EA0, '分支A'),
    (0x08048EB0, 'memcmp前'),
    (0x08048EBE, 'memcmp'),
    (0x08048EC6, 'memcmp通过'),
    (0x08048ED0, '★写8A=2'),
    (0x08048FA4, '分支B'),
    (0x08048FB8, '★写89'),
    (0x08048FFE, '辅助'),
    (0x0804926D, 'cmd分派器'),
    (0x08049018, '0x08049018'),
    (0x08049066, 'arg1==4'),
    (0x08046A6D, '字段写入器'),
    (0x08046A90, '取字段路径'),
    (0x08046AC0, '轮询外层'),
    (0x0803147A, '设备读'),
    (0x08031616, '设备发起'),
]

WATCH = [0x2000858A, 0x20008589, 0x20008577, 0x20008573, 0x200083D0]


def main():
    ps = ProtoSim(FW)
    assert ps.boot(), 'boot 失败'
    uc = ps.uc
    rd = ps.rd
    names = {a: n for a, n in KEY}
    order = []
    cnt = {}

    def on_code(u, addr, size, user):
        cnt[addr] = cnt.get(addr, 0) + 1
        order.append((addr, u.reg_read(UC_ARM_REG_R0),
                      u.reg_read(UC_ARM_REG_R1), u.reg_read(UC_ARM_REG_R2),
                      [rd(w, 1) for w in WATCH]))

    for a, _ in KEY:
        uc.hook_add(UC_HOOK_CODE, on_code, begin=a, end=a)

    base = DEVTBL + CH * STRIDE
    ps.wr(base + 0x12, 2, 1)
    ps.wr(0x20008400, 0, 1)
    ps.wr(0x200083D0, 0x20008400, 4)
    print('设备应答: [0x%08X]=2   [0x200083D0]=0x%08X'
          % (base + 0x12, rd(0x200083D0)))
    print('监视: %s' % ['0x%08X' % w for w in WATCH])

    ok, ret = ps.call(0x08048D52, (6,), limit=300000)
    print('\nHSM: ok=%s ret=%s' % (ok, ret))

    print('\n各点命中:')
    for a, n in sorted(cnt.items(), key=lambda x: -x[1]):
        print('  %-20s 0x%08X ×%d' % (names.get(a, '?'), a, n))

    print('\n执行序列（后 60 条）:')
    for (a, r0, r1, r2, w) in order[-60:]:
        print('  %-20s r0=%-9d r1=%-9d r2=%-4d  监视=%s'
              % (names.get(a, '0x%08X' % a), r0, r1, r2,
                 ' '.join('%02X' % x for x in w)))

    print('\n最终: S8A=%d S89=%d PHASE=%d 字段区=%s'
          % (rd(0x2000858A, 1), rd(0x20008589, 1), rd(0x20008577, 1),
             bytes(uc.mem_read(0x20001E80, 20)).hex(' ')))


if __name__ == '__main__':
    main()
