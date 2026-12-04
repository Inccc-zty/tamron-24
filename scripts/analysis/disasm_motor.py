#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""反汇编 0x08032D00-0x08033200: 疑似步进马达驱动(GPIOE反复引用) 找步进+延时循环"""
import os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
import capstone
from capstone.arm_const import ARM_REG_PC

FW = os.path.join(HERE, "F051_24mm_固件明文镜像_STM32.bin")
data = open(FW, "rb").read()
BASE = 0x08000000
md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB)
md.detail = True

print("=== 0x08032D40-0x08032F80 (GPIO 驱动区) ===")
for ins in md.disasm(data[0x032D40:0x032F80], 0x08032D40):
    tgt=""
    for op in ins.operands:
        if op.type==capstone.CS_OP_MEM and op.mem.base==ARM_REG_PC: tgt=f"  ; ->0x{ins.address+4+op.mem.disp:08X}"
    print(f"  0x{ins.address:08X}: {ins.mnemonic:<9} {ins.op_str:<26}{tgt}")
print("\n=== 0x080330C0-0x08033240 (GPIOE 步进相序驱动) ===")
for ins in md.disasm(data[0x0330C0:0x033240], 0x080330C0):
    tgt=""
    for op in ins.operands:
        if op.type==capstone.CS_OP_MEM and op.mem.base==ARM_REG_PC: tgt=f"  ; ->0x{ins.address+4+op.mem.disp:08X}"
    print(f"  0x{ins.address:08X}: {ins.mnemonic:<9} {ins.op_str:<26}{tgt}")
EOF_PRINT=None
