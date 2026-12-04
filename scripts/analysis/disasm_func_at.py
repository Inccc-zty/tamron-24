#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""反汇编包含指定地址的函数：自动回溯函数入口(push)，从入口反汇编。"""
import os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
import capstone
from capstone.arm_const import ARM_REG_PC
b = open(os.path.join(HERE, "F051_24mm_固件明文镜像_STM32.bin"), "rb").read()
BASE = 0x08000000
md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB)
md.detail = True

def find_func_start(addr, back=0x600):
    """从 addr 往前找函数入口：push 含 lr。"""
    off = addr - BASE
    for o in range(off, max(0, off-back), -2):
        h1 = int.from_bytes(b[o:o+2], "little")
        # 16位 push {..,lr}: 0xB400-0xB5FF (M=1)
        if 0xB400 <= h1 <= 0xB5FF and (h1 & 0x0400):
            return BASE + o
        # 32位 push.w: h1=0xE92D
        if h1 == 0xE92D:
            h2 = int.from_bytes(b[o+2:o+4], "little")
            if h2 & 0x4000:  # lr bit
                return BASE + o
    return addr & ~1

def disasm_func(addr, extend=0x80, title=""):
    start = find_func_start(addr)
    end = addr + extend
    print("\n===== %s\n  函数入口 0x%08X (目标0x%08X) =====" % (title, start, addr))
    for ins in md.disasm(b[start-BASE:end-BASE], start):
        ann = ""
        if ins.mnemonic in ("bl", "blx"):
            try: ann = "  ;; CALL 0x%08X" % (ins.operands[0].imm & ~1)
            except: pass
        for op in ins.operands:
            if op.type == capstone.CS_OP_MEM and op.mem.base == ARM_REG_PC:
                t = ((ins.address+4) & ~3) + op.mem.disp
                extra = ""
                toff = t-BASE
                if 0 <= toff < len(b)-4:
                    v = int.from_bytes(b[toff:toff+4],"little")
                    extra = "=0x%08X" % v
                    if 0x0804D000 <= v <= 0x08060000: extra += " [字符串]"
                ann = "  ->0x%08X%s" % (t, extra)
        mark = " <<<" if ins.address == addr else ""
        print("  0x%08X: %-10s %-26s%s%s" % (ins.address, ins.mnemonic, ins.op_str, ann, mark))

disasm_func(0x0804317C, 0x40, "Welcome ADJUST MODE 所在函数")
