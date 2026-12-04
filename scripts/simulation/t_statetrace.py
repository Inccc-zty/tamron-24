#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""t_statetrace.py — 运行时写钩：捕获 boot 期间对系统状态字节 0x20008580 的每一次写入

证据性质：observation（仿真器真实执行中抓取到的内存写）。
目的：定位是谁把状态初值写成 4（待机），为逆向 4→6 握手迁移提供锚点。
"""
import struct
from unicorn import *
from unicorn.arm_const import *
import capstone
from proto_sim import ProtoSim

TARGET = 0x20008580
SAFE = 0x0802E41C


def main():
    ps = ProtoSim(verbose=False)
    uc = ps.uc

    events = []

    def on_write(u, access, address, size, value, user):
        if address == TARGET:
            pc = u.reg_read(UC_ARM_REG_PC)
            events.append((pc, size, value & 0xFF if size <= 1 else value))

    # 在 boot 前挂写钩（单字节地址，覆盖 strb/str 触达）
    hh = uc.hook_add(UC_HOOK_MEM_WRITE, on_write, begin=TARGET, end=TARGET)

    ok = ps.boot()
    print('boot 成功:', ok)
    print('boot 后 [0x20008580] = 0x%02X' % (ps.rd(TARGET, 1)))

    uc.hook_del(hh)

    # 反汇编每条写事件附近的指令，确认 store 指令与源寄存器
    md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB | capstone.CS_MODE_MCLASS)
    md.skipdata = True
    fw = ps.sim.fw

    def dis_at(addr, n=6):
        off = addr - 0x08000000
        out = []
        for i in md.disasm(fw[off - 16:off + n * 4 + 16], addr - 16):
            out.append(i)
            if i.address >= addr + n * 2:
                break
        return out

    print('\n=== boot 期间对 0x20008580 的写入事件（共 %d）===' % len(events))
    for (pc, size, val) in events:
        # store 指令通常在 pc 之前（pc 是 store 之后的下一条）
        blk = dis_at(pc, 4)
        # 找最近的 str/strb/strh 触及 0x20008580
        store_line = ''
        for i in blk:
            if i.mnemonic.startswith('str') and ('0x20008580' in i.op_str or '20008580' in i.op_str):
                store_line = '0x%08X: %s %s' % (i.address, i.mnemonic, i.op_str)
                break
        print('  PC=0x%08X  size=%d  val=%d  store:%s' % (pc, size, val, store_line))

    # 把每个事件 PC 归并到所在函数（向前找 push）
    def fn_start(pc):
        off = pc - 0x08000000
        a = pc
        while a >= 0x08000000:
            chunk = fw[max(0, a - 0x08000000) - 2: a - 0x08000000 + 2]
            # 简单：用 capstone 反推不好；改为回扫 push
            i = next(md.disasm(fw[a - 0x08000000 - 4: a - 0x08000000 + 4], a - 4), None)
            if i and i.mnemonic == 'push':
                return a - 4
            a -= 2
            if pc - a > 6000:
                return pc - 6000
        return pc

    print('\n=== 写入者所在函数区间 ===')
    for (pc, size, val) in events:
        print('  val=%d  @PC=0x%08X  fn~0x%08X' % (val, pc, fn_start(pc)))


if __name__ == '__main__':
    main()
