#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""1) cmd08 完整反汇编(确认所有速度参数) 2) cmd07马达动作是否用PWM查表(对焦特征)"""
import os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
import capstone
from capstone.arm_const import ARM_REG_PC
b = open(os.path.join(HERE,"F051_24mm_固件明文镜像_STM32.bin"),"rb").read()
BASE=0x08000000
md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB)
md.detail=True

print("=== cmd07 马达动作区 0x0803AA80-0x0803AB80 (看是否用PWM查表/多个速度) ===")
for ins in md.disasm(b[0x03AA80:0x03AB80],0x0803AA80):
    ann=""
    if ins.mnemonic=="bl":
        try: ann=f"  ;; CALL 0x{ins.operands[0].imm&~1:08X}"
        except: pass
    for op in ins.operands:
        if op.type==capstone.CS_OP_MEM and op.mem.base==ARM_REG_PC:
            t=ins.address+4+op.mem.disp; ann+=f"  ->0x{t:08X}"
    print(f"  0x{ins.address:08X}: {ins.mnemonic:<9} {ins.op_str:<30}{ann}")
EOF_PRINT=None
