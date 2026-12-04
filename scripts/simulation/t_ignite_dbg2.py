#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""t_ignite_dbg2.py — 定位 cmd=0xE 派发为何不返回

【已定位】
  0x08048D52 执行序列：
    入口 → 复制ROM表 → cmd=3 → cmd=0 → 循环1(11次) → cmd=0xE → 【卡住】
  即 `bl 0x0802E046(cls=0, a1=0xE, a2=4, a3=0)` 之后没有再回HSM。

【本脚本】hook cmd 分派器与其内部所有 case 分支，看 cmd=0xE 落到哪个 case、
      以及 case 内又调了什么。
"""
import struct
from collections import Counter

from proto_sim import ProtoSim
from unicorn import UC_HOOK_CODE
from unicorn.arm_const import UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2

FW = 'fw_F051_ver03.bin'

KEY = [
    (0x0804926D, 'cmd分派器入口'),
    (0x0804928E, 'case0'),
    (0x080492A4, 'case2'),
    (0x080492AC, 'case3'),
    (0x080492B8, 'case4'),
    (0x080492D2, 'case5'),
    (0x080492D8, 'case6'),
    (0x080492E0, '默认/返回'),
    (0x08049018, '0x08049018'),
    (0x08049066, 'arg1==4 分支'),
    (0x0804908A, 'arg1==5 分支'),
    (0x08049092, 'arg1==5 续'),
    (0x08048D34, '复制ROM表'),
    (0x08046A6D, '字段写入器'),
    (0x0803E756, 'memcpy 0x803E756'),
    (0x0803E772, 'memset 0x803E772'),
    (0x0803E78A, 'memcmp 0x803E78A'),
]


def main():
    ps = ProtoSim(FW)
    assert ps.boot(), 'boot 失败'
    uc = ps.uc
    order = []
    cnt = Counter()

    def on_code(u, addr, size, user):
        cnt[addr] += 1
        if len(order) < 300:
            order.append((addr, u.reg_read(UC_ARM_REG_R0),
                          u.reg_read(UC_ARM_REG_R1), u.reg_read(UC_ARM_REG_R2)))

    for a, _ in KEY:
        uc.hook_add(UC_HOOK_CODE, on_code, begin=a, end=a)

    ok, ret = ps.call(0x08048D52, (6,), limit=60000)
    print('ok=%s ret=%s' % (ok, ret))
    names = {a: n for a, n in KEY}
    print('\n各点命中:')
    for a, n in cnt.most_common():
        print('  %-24s 0x%08X  ×%d' % (names.get(a, '?'), a, n))

    print('\n执行序列（cmd 分派器相关，后 40 条）:')
    rel = [(a, r0, r1, r2) for (a, r0, r1, r2) in order
           if a in (0x0804926D, 0x0804928E, 0x080492A4, 0x080492AC,
                    0x080492B8, 0x080492D2, 0x080492D8, 0x080492E0,
                    0x08049018, 0x08049066, 0x0804908A, 0x08048D34,
                    0x08046A6D)]
    for (a, r0, r1, r2) in rel[-40:]:
        print('  %-24s r0=%-10d r1=%-10d r2=%d'
              % (names.get(a, '0x%08X' % a), r0, r1, r2))

    print('\n最后 25 条（任意点）:')
    for (a, r0, r1, r2) in order[-25:]:
        print('  %-24s r0=%-10d r1=%-10d r2=%d'
              % (names.get(a, '0x%08X' % a), r0, r1, r2))


if __name__ == '__main__':
    main()
