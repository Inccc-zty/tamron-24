#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""反汇编 IRADJ 光圈调整处理函数，追踪底层驱动与速度。"""
import os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
import capstone
from capstone.arm_const import ARM_REG_PC
b = open(os.path.join(HERE, "F051_24mm_固件明文镜像_STM32.bin"), "rb").read()
BASE = 0x08000000
md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB)
md.detail = True

def disasm(start, end, title):
    print("\n===== %s =====" % title)
    for ins in md.disasm(b[start-BASE:end-BASE], start):
        ann = ""
        if ins.mnemonic in ("bl", "blx"):
            try:
                ann = "  ;; CALL 0x%08X" % (ins.operands[0].imm & ~1)
            except:
                pass
        for op in ins.operands:
            if op.type == capstone.CS_OP_MEM and op.mem.base == ARM_REG_PC:
                t = ins.address + 4 + op.mem.disp
                ann += "  ->[0x%08X]" % t
                toff = t - BASE
                if 0 <= toff < len(b) - 4:
                    ann += "=0x%08X" % int.from_bytes(b[toff:toff+4], "little")
        print("  0x%08X: %-10s %-30s%s" % (ins.address, ins.mnemonic, ins.op_str, ann))

disasm(0x08047DC0, 0x08047F88, "IRADJ 光圈调整处理")
