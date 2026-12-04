#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""反汇编读取版本常量区的函数 (0x0802DCF0 - 0x0802DD92)"""
import os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
import capstone
from capstone.arm_const import ARM_REG_PC

FW = os.path.join(HERE, "F051_24mm_固件明文镜像_STM32.bin")
data = open(FW, "rb").read()
BASE = 0x08000000
md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB)
md.detail = True

start = 0x02DCF0
end = 0x02DD92
print(f"=== 反汇编 flash 0x{start:X}-0x{end:X} ===")
code = data[start:end]
for insn in md.disasm(code, BASE+start):
    # 标注 ldr pc 相对目标
    tgt = ""
    for op in insn.operands:
        if op.type == capstone.CS_OP_MEM and op.mem.base == ARM_REG_PC:
            tgt = f"  ; -> 0x{insn.address+4+op.mem.disp:08X}"
    print(f"  0x{insn.address:08X}: {insn.mnemonic:<9} {insn.op_str:<22}{tgt}")
EOF_PRINT=None
