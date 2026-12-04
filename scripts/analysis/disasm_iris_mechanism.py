#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""反汇编 0x080393C4(r0=3) 和 0x08039424(r0=4) - 0x080392F8 的机构3/4(疑似光圈)"""
import os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
import capstone
from capstone.arm_const import ARM_REG_PC

FW = os.path.join(HERE, "F051_24mm_固件明文镜像_STM32.bin")
data = open(FW, "rb").read()
BASE = 0x08000000
md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB)
md.detail = True

for lo,hi,name in [(0x0393C4,0x039420,"r0=3"),(0x039420,0x039500,"r0=4 0x08039420-0x08039500")]:
    print(f"=== 0x{lo:04X}-0x{hi:04X} [{name}] ===")
    for ins in md.disasm(data[lo:hi], 0x08000000+lo):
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
