#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""反汇编完整命令分发 0x08033A8E-0x08033C40, 找光圈/对焦命令"""
import os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
import capstone
from capstone.arm_const import ARM_REG_PC

FW = os.path.join(HERE, "F051_24mm_固件明文镜像_STM32.bin")
data = open(FW, "rb").read()
BASE = 0x08000000
md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB)
md.detail = True

print("=== 命令分发 0x08033A8E-0x08033C40 ===")
for ins in md.disasm(data[0x033A8E:0x033C40], 0x08033A8E):
    ann=""
    if ins.mnemonic=="bl":
        try: ann=f"  ;; CALL 0x{ins.operands[0].imm&~1:08X}"
        except: pass
    for op in ins.operands:
        if op.type==capstone.CS_OP_MEM and op.mem.base==ARM_REG_PC:
            t=ins.address+4+op.mem.disp; ann=f"  ;; ->0x{t:08X}"
    print(f"  0x{ins.address:08X}: {ins.mnemonic:<9} {ins.op_str:<24}{ann}")
EOF_PRINT=None
