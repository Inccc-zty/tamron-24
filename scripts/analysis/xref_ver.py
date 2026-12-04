#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""全固件反汇编, 交叉引用版本常量区 (0x0802DD80-0x0802DD90)"""
import os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
import capstone
from capstone.arm_const import ARM_REG_PC

FW = os.path.join(HERE, "F051_24mm_固件明文镜像_STM32.bin")
data = open(FW, "rb").read()
BASE = 0x08000000
md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB)
md.detail = True

TARGET_LO = 0x0802DD80
TARGET_HI = 0x0802DD90

print("=== 引用版本常量区 (0x0802DD80-0x0802DD90) 的指令 ===")
found = []
code = data
# 线性扫描, 对齐 thumb 按 2 字节步进
for off in range(0, len(code)-2, 2):
    addr = BASE + off
    insns = list(md.disasm(code[off:off+8], addr, 1))
    if not insns: continue
    insn = insns[0]
    # 找 ldr rx, [pc, #imm] / adr 等 pc 相对
    tgt = None
    if insn.operands:
        for op in insn.operands:
            if op.type == capstone.CS_OP_MEM and op.mem.base == ARM_REG_PC:
                # imm = op.mem.disp; pc 值 = 当前指令地址+4 (thumb)
                tgt = insn.address + 4 + op.mem.disp
                break
    if tgt is not None and TARGET_LO <= tgt <= TARGET_HI:
        found.append((addr, insn.mnemonic, insn.op_str, tgt))
        print(f"  0x{addr:08X}: {insn.mnemonic:<8} {insn.op_str:<24} -> 0x{tgt:08X}")

print(f"\n共 {len(found)} 处引用")
EOF_PRINT=None
