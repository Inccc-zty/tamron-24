#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""搜索字符串地址的小端指针（字面量池），再定位引用它的 ldr。"""
import os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
import capstone
from capstone.arm_const import ARM_REG_PC
b = open(os.path.join(HERE, "F051_24mm_固件明文镜像_STM32.bin"), "rb").read()
BASE = 0x08000000
md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB)
md.detail = True

strs = {
    "Welcome ADJUST MODE": 0x0804DB14,
    "MAIN_SETUP": 0x0804E32C,
    "Don't Write Version": 0x0804DCF0,
    "E 24mm F2.8 F051": 0x0804D558,
}

for name, a in strs.items():
    print("\n===== [%s] @0x%08X =====" % (name, a))
    # 搜索指针常量（地址可能以多种对齐出现）
    for delta in range(-2, 3):
        val = a + delta
        needle = val.to_bytes(4, "little")
        pos = 0
        while True:
            i = b.find(needle, pos)
            if i < 0:
                break
            pool_addr = BASE + i
            # 找引用该字面量池的 ldr：在 pool_addr 前 0x400 内扫描
            refs = []
            lo = max(0, i - 0x400)
            for off in range(lo, i, 2):
                addr = BASE + off
                try:
                    ins = list(md.disasm(b[off:off+4], addr, 1))
                except:
                    continue
                if ins and ins[0].mnemonic.startswith("ldr"):
                    for op in ins[0].operands:
                        if op.type == capstone.CS_OP_MEM and op.mem.base == ARM_REG_PC:
                            t = ((addr + 4) & ~3) + op.mem.disp
                            if t == pool_addr:
                                refs.append(addr)
            print("  字面量池@0x%08X (字符串+%d) 引用ldr: %s"
                  % (pool_addr, delta, ["0x%08X" % r for r in refs] or "无(可能直接数据)"))
            pos = i + 1
