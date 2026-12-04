#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""反汇编 0x0802D680-0x0802D810: 多GPIO相序驱动(疑似步进马达)"""
import os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
import capstone
from capstone.arm_const import ARM_REG_PC

FW = os.path.join(HERE, "F051_24mm_固件明文镜像_STM32.bin")
data = open(FW, "rb").read()
BASE = 0x08000000
md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB)
md.detail = True

print("=== 0x0802D680-0x0802D810 (多GPIO步进驱动) ===")
for ins in md.disasm(data[0x02D680:0x02D810], 0x0802D680):
    ann=""
    if ins.mnemonic=="bl":
        try: ann=f"  ;; CALL 0x{ins.operands[0].imm&~1:08X}"
        except: pass
    for op in ins.operands:
        if op.type==capstone.CS_OP_MEM and op.mem.base==ARM_REG_PC:
            t=ins.address+4+op.mem.disp
            tag=f"0x{t:08X}"
            if t in (0x0802DA5C,0x0802DA64,0x0802DA68,0x0802DD64,0x0802DD70,0x0802DAD8,0x0802DA6C):
                tag+="[GPIO]"
            ann=f"  ;; ->{tag}"
    print(f"  0x{ins.address:08X}: {ins.mnemonic:<9} {ins.op_str:<24}{ann}")
EOF_PRINT=None
