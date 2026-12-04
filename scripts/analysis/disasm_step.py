#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""反汇编 0x802e5b0 (最内层调用, 疑似步进/延时) 及其调用方"""
import os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
import capstone
from capstone.arm_const import ARM_REG_PC

FW = os.path.join(HERE, "F051_24mm_固件明文镜像_STM32.bin")
data = open(FW, "rb").read()
BASE = 0x08000000
md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB)
md.detail = True

# 0x802e5b0 所在 flash 偏移
off = 0x02E5B0 - 0x000000  # 内存0x0802E5B0 -> flash 0x02E5B0
print("=== 反汇编 0x0802E5A0-0x0802E620 (函数 0x802e5b0) ===")
for insn in md.disasm(data[0x02E5A0:0x02E620], 0x0802E5A0):
    tgt=""
    for op in insn.operands:
        if op.type==capstone.CS_OP_MEM and op.mem.base==ARM_REG_PC:
            tgt=f"  ; ->0x{insn.address+4+op.mem.disp:08X}"
    print(f"  0x{insn.address:08X}: {insn.mnemonic:<9} {insn.op_str:<26}{tgt}")
EOF_PRINT=None
