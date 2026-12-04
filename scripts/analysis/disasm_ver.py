#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""反汇编 F051 固件 @0x02DD88 版本常量附近, 确认版本号用途"""
import os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import capstone

FW = os.path.join(HERE, "F051_24mm_固件明文镜像_STM32.bin")
data = open(FW, "rb").read()
BASE = 0x08000000
FLASH = 0x02DD70   # 起始偏移

md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB)
md.detail = True

print(f"=== 反汇编 flash 偏移 0x02DD70 (地址 0x{0x0802DD70:X}) ===")
code = data[FLASH:FLASH+0x120]
for insn in md.disasm(code, BASE+FLASH):
    print(f"  0x{insn.address:08X}: {insn.mnemonic:<8} {insn.op_str}")
EOF_PRINT=None
