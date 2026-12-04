#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""反汇编字面量池前代码，定位 Welcome/Don'tWrite/E24mm 引用点。"""
import os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
import capstone
from capstone.arm_const import ARM_REG_PC
b = open(os.path.join(HERE, "F051_24mm_固件明文镜像_STM32.bin"), "rb").read()
BASE = 0x08000000
md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB)
md.detail = True

def disasm(start, end, title, pools=None):
    print("\n===== %s =====" % title)
    for ins in md.disasm(b[start-BASE:end-BASE], start):
        ann = ""
        if ins.mnemonic in ("bl", "blx"):
            try: ann = "  ;; CALL 0x%08X" % (ins.operands[0].imm & ~1)
            except: pass
        for op in ins.operands:
            if op.type == capstone.CS_OP_MEM and op.mem.base == ARM_REG_PC:
                t = ((ins.address + 4) & ~3) + op.mem.disp
                extra = ""
                toff = t - BASE
                if 0 <= toff < len(b)-4:
                    v = int.from_bytes(b[toff:toff+4], "little")
                    extra = "=0x%08X" % v
                    if 0x0804D000 <= v <= 0x08060000:
                        extra += " (字符串)"
                ann = "  ->0x%08X%s" % (t, extra)
        print("  0x%08X: %-10s %-26s%s" % (ins.address, ins.mnemonic, ins.op_str, ann))

# Welcome 字面量池 @0x080439F8
disasm(0x08043980, 0x08043A00, "Welcome ADJUST MODE 引用区")
# Don't Write Version 字面量池 @0x080437DC
disasm(0x08043790, 0x080437E0, "Don't Write Version 引用区")
