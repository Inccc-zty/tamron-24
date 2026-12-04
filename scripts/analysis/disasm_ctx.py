#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""反汇编 0x08033980-0x08033B40: 调用主状态机的函数上下文, 判断是光圈还是别的"""
import os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
import capstone
from capstone.arm_const import ARM_REG_PC

FW = os.path.join(HERE, "F051_24mm_固件明文镜像_STM32.bin")
data = open(FW, "rb").read()
BASE = 0x08000000
md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB)
md.detail = True

print("=== 反汇编 0x080339A0-0x08033B20 ===")
code=data[0x0339A0:0x033B20]
for ins in md.disasm(code, 0x080339A0):
    tgt=""
    for op in ins.operands:
        if op.type==capstone.CS_OP_MEM and op.mem.base==ARM_REG_PC: tgt=f"  ; ->0x{ins.address+4+op.mem.disp:08X}"
    print(f"  0x{ins.address:08X}: {ins.mnemonic:<9} {ins.op_str:<26}{tgt}")
EOF_PRINT=None
