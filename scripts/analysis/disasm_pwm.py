#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""反汇编 0x8037e48(cmd08的PWM处理) 和 0x803ab00(cmd07的马达动作), 看驱动什么外设"""
import os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
import capstone
from capstone.arm_const import ARM_REG_PC

FW = os.path.join(HERE, "F051_24mm_固件明文镜像_STM32.bin")
data = open(FW, "rb").read()
BASE = 0x08000000
md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB)
md.detail = True

def dis(mem_start, mem_end, label, note=set()):
    print(f"=== {label} ===")
    for ins in md.disasm(data[mem_start-BASE:mem_end-BASE], mem_start):
        ann=""
        if ins.mnemonic=="bl":
            try: ann=f"  ;; CALL 0x{ins.operands[0].imm&~1:08X}"
            except: pass
        for op in ins.operands:
            if op.type==capstone.CS_OP_MEM and op.mem.base==ARM_REG_PC:
                t=ins.address+4+op.mem.disp
                tag=f"0x{t:08X}"
                # 标注外设地址
                if 0x40000000<=t<0x50000000: tag+=" [PERIPH]"
                ann=f"  ;; ->{tag}"
        if ins.mnemonic in ("b","beq","bne","bhs","bls","b.w","beq.w","bne.w"):
            try: ann=f"  ;; ->0x{ins.operands[0].imm&~1:08X}"
            except: pass
        print(f"  0x{ins.address:08X}: {ins.mnemonic:<9} {ins.op_str:<24}{ann}")

dis(0x08037E48, 0x08037F60, "0x8037e48 (cmd08 PWM 处理)")
dis(0x0803AB00, 0x0803AC00, "0x803ab00 (cmd07 马达动作)")
EOF_PRINT=None
