#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""t_actreg.py — 运行时：hook 写入 0x20001BE4（激活函数注册槽），捕获注册者 PC；
以及 dump 0x20001B80..0x20001C70 这张 RAM 派发表的结构。

证据性质：runtime（仿真器执行）。
"""
from unicorn import *
from unicorn.arm_const import *
from proto_sim import ProtoSim

SLOT = 0x20001BE4
SAFE = 0x0802E41C


def main():
    ps = ProtoSim(verbose=False)
    uc = ps.uc

    # 1) dump 表结构
    print('=== RAM 派发表 0x20001B80..0x20001C70 ===')
    for a in range(0x20001B80, 0x20001C70, 4):
        v = ps.rd(a, 4)
        mark = '  <<< 激活函数 0x0802BE7C!' if (v & ~1) == 0x0802BE7C else ''
        # 判断是否像代码指针
        kind = '代码' if (v & ~1) >= 0x08000000 and (v & ~1) < 0x08060000 else ('数据' if v != 0 else '0')
        print('  0x%08X: 0x%08X  [%s]%s' % (a, v, kind, mark))

    # 2) hook 写入 SLOT，捕获注册者
    ev = {}

    def on_write(u, access, address, size, value, user):
        if address == SLOT:
            ev['pc'] = u.reg_read(UC_ARM_REG_PC)
            ev['val'] = value
            u.emu_stop()

    hh = uc.hook_add(UC_HOOK_MEM_WRITE, on_write, begin=SLOT, end=SLOT)
    ps.boot()
    uc.hook_del(hh)
    if 'pc' in ev:
        print('\n=== 注册者（写 0x20001BE4 = 0x%08X 的 PC）===' % ev['val'])
        print('  PC = 0x%08X' % ev['pc'])
        from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB, CS_MODE_MCLASS
        md = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS)
        fw = ps.sim.fw
        off = ev['pc'] - 0x08000000
        for i in md.disasm(fw[off - 8:off + 16], ev['pc'] - 8):
            print('    0x%08X: %s %s' % (i.address, i.mnemonic, i.op_str))
    else:
        print('\n(boot 期间未重新写入该槽——注册发生在更早或更晚)')


if __name__ == '__main__':
    main()
