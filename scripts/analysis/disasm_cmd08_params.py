#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""反汇编 0x0803E85A (cmd08调用) + 确认 cmd08 结构所有参数"""
import os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
import capstone
from capstone.arm_const import ARM_REG_PC
b = open(os.path.join(HERE,"F051_24mm_固件明文镜像_STM32.bin"),"rb").read()
BASE=0x08000000
md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB)
md.detail=True

print("=== 0x0803E850-0x0803E8B0 (cmd08 调用的写入函数) ===")
for ins in md.disasm(b[0x03E850:0x03E8B0],0x0803E850):
    ann=""
    if ins.mnemonic=="bl":
        try: ann=f"  ;; CALL 0x{ins.operands[0].imm&~1:08X}"
        except: pass
    for op in ins.operands:
        if op.type==capstone.CS_OP_MEM and op.mem.base==ARM_REG_PC:
            t=ins.address+4+op.mem.disp; ann+=f"  ->0x{t:08X}"
    print(f"  0x{ins.address:08X}: {ins.mnemonic:<9} {ins.op_str:<30}{ann}")

print("\n=== cmd08 PWM结构 0x0803BADC 初始化确认 (cmd08开头 0x0803B6C8-0x0803B716) ===")
for ins in md.disasm(b[0x03B6C8:0x03B716],0x0803B6C8):
    ann=""
    for op in ins.operands:
        if op.type==capstone.CS_OP_MEM and op.mem.base==ARM_REG_PC:
            t=ins.address+4+op.mem.disp; ann=f"  ->0x{t:08X}"
    print(f"  0x{ins.address:08X}: {ins.mnemonic:<9} {ins.op_str:<30}{ann}")
EOF_PRINT=None
