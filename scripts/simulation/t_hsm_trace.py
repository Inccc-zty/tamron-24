#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""t_hsm_trace.py — 追踪握手状态机 0x08048D52 内部走向，定位卡点

方法：hook 一串关键地址，记录进入顺序；看它停在哪个分支、是否死循环。
"""
import struct

from proto_sim import ProtoSim
from unicorn import UC_HOOK_CODE
from unicorn.arm_const import UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2

FW = 'fw_F051_ver03.bin'

HSM = 0x08048D52
KEY = [
    0x08048D52,   # 入口
    0x08048D5E,   # 清 S8A? (写 0x200083E8)
    0x08048D66,   # bl 0x802E046(cmd=3)
    0x08048D72,   # bl 0x802E046(cmd=0)
    0x08048D98,   # 循环内 bl 0x802E5B0
    0x08048DBC,   # bl 0x802E046(cmd=0xE)
    0x08048E90,   # 状态分支入口
    0x08048EA0,   # 分支 A
    0x08048EBE,   # memcmp
    0x08048ED0,   # 写 0x2000858A=2
    0x08048FA4,   # 分支 B
    0x08048FB8,   # 写 0x20008589
    0x08048FFE,   # 辅助
    0x08048D34,   # 复制 ROM 表
]

SAFE = 0x0802E41C


def main():
    ps = ProtoSim(FW)
    assert ps.boot(), 'boot 失败'
    uc = ps.uc
    seq = []
    state = {'n': 0}

    def on_code(u, addr, size, user):
        if addr in KEY:
            seq.append((addr, u.reg_read(UC_ARM_REG_R0),
                        u.reg_read(UC_ARM_REG_R1), u.reg_read(UC_ARM_REG_R2)))
        if addr == SAFE:
            u.emu_stop()

    for a in KEY + [SAFE]:
        uc.hook_add(UC_HOOK_CODE, on_code, begin=a, end=a)

    ok, ret = ps.call(HSM, (6,), limit=6000)
    print('HSM(cmd=6): ok=%s ret=%s  记录 %d 条' % (ok, ret, len(seq)))
    names = {a: n for a, n in zip(KEY, [
        '入口 0x08048D52', '清标志', 'cmd=3', 'cmd=0', '内层bl 0x802E5B0',
        'cmd=0xE', '状态分支', '分支A', 'memcmp', '★写8A=2', '分支B',
        '★写89', '辅助0x08048FFE', '复制ROM表'])}
    from collections import Counter
    c = Counter(a for a, _, _, _ in seq)
    print('\n各点命中次数:')
    for a, n in c.most_common():
        print('  %-24s ×%d' % (names.get(a, '0x%08X' % a), n))

    print('\n前 40 条执行序列:')
    for (a, r0, r1, r2) in seq[:40]:
        print('  %-24s r0=%d r1=%d r2=%d' % (names.get(a, '0x%08X' % a),
                                             r0, r1, r2))

    # 看状态变量 [sl]
    print('\n读 sl 相关状态: 0x20008589=%d 0x2000858A=%d 0x20008577(PHASE)=%d'
          % (ps.rd(0x20008589, 1), ps.rd(0x2000858A, 1),
             ps.rd(0x20008577, 1)))


if __name__ == '__main__':
    main()
