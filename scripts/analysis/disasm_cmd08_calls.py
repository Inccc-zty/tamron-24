#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""确认 cmd08 调用的 0x08032E36/0x08032E46/0x08037E48 控制什么"""
import os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
import capstone
from capstone.arm_const import ARM_REG_PC
b = open(os.path.join(HERE,"F051_24mm_固件明文镜像_STM32.bin"),"rb").read()
BASE=0x08000000
md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB)
md.detail=True

for lo,hi,name in [(0x032E30,0x032E70,"0x08032E36/46"),(0x037E48,0x037F00,"0x08037E48 PWM处理")]:
    print(f"=== {name} ===")
    for ins in md.disasm(b[lo:hi],BASE+lo):
        ann=""
        if ins.mnemonic=="bl":
            try: ann=f"  ;; CALL 0x{ins.operands[0].imm&~1:08X}"
            except: pass
        for op in ins.operands:
            if op.type==capstone.CS_OP_MEM and op.mem.base==ARM_REG_PC:
                t=ins.address+4+op.mem.disp; ann=f"  ;; ->0x{t:08X}"
        print(f"  0x{ins.address:08X}: {ins.mnemonic:<9} {ins.op_str:<28}{ann}")
    print()
EOF_PRINT=None
