#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""反汇编 cmd08 子函数：0x0803E85A(发命令) 0x08037E48(PWM设置) 0x08032E36/46。"""
import os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
import capstone
from capstone.arm_const import ARM_REG_PC
b = open(os.path.join(HERE, "F051_24mm_固件明文镜像_STM32.bin"), "rb").read()
BASE = 0x08000000
md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB)
md.detail = True

def lit_target(ins):
    pc = ins.address + 4
    return (pc & ~3) + [op.mem.disp for op in ins.operands
                        if op.type == capstone.CS_OP_MEM and op.mem.base == ARM_REG_PC][0]

def disasm(start, size, title):
    print("\n===== %s =====" % title)
    end = start + size
    for ins in md.disasm(b[start-BASE:end-BASE], start):
        ann = ""
        if ins.mnemonic in ("bl", "blx"):
            try: ann = "  ;; CALL 0x%08X" % (ins.operands[0].imm & ~1)
            except: pass
        if "pc" in ins.op_str and ins.mnemonic.startswith(("ldr", "adr")):
            try:
                t = lit_target(ins)
                toff = t - BASE
                extra = ""
                if 0 <= toff < len(b)-4: extra = "=0x%08X" % int.from_bytes(b[toff:toff+4],"little")
                ann = "  ->0x%08X%s" % (t, extra)
            except: pass
        print("  0x%08X: %-10s %-28s%s" % (ins.address, ins.mnemonic, ins.op_str, ann))

disasm(0x0803E85A, 0xC0, "协处理器发命令 0x0803E85A")
disasm(0x08037E48, 0x90, "PWM/电机设置 0x08037E48")
