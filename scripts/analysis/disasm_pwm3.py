#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""1) 0x8037e48 完整反汇编: 追踪 PWM 值写到哪里(找 TIM/外设) 2) 反汇编 0x08039700-0x08039900 (含 #0x5000)"""
import os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
import capstone
from capstone.arm_const import ARM_REG_PC

FW = os.path.join(HERE, "F051_24mm_固件明文镜像_STM32.bin")
data = open(FW, "rb").read()
BASE = 0x08000000
md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB)
md.detail = True

def dis(ms, me, label, show_periph=True):
    print(f"=== {label} ===")
    for ins in md.disasm(data[ms-BASE:me-BASE], ms):
        ann=""
        if ins.mnemonic=="bl":
            try: ann=f"  ;; CALL 0x{ins.operands[0].imm&~1:08X}"
            except: pass
        for op in ins.operands:
            if op.type==capstone.CS_OP_MEM and op.mem.base==ARM_REG_PC:
                t=ins.address+4+op.mem.disp
                if show_periph and 0x40000000<=t<0x50000000: ann=f"  ;; ->0x{t:08X} [PERIPH]"
                else: ann=f"  ;; ->0x{t:08X}"
        # 大立即数写入 (TIM寄存器)
        if ins.mnemonic.startswith("str") and show_periph:
            for op in ins.operands:
                if op.type==capstone.CS_OP_MEM and op.mem.base==ARM_REG_PC:
                    t=ins.address+4+op.mem.disp
                    if 0x40000000<=t<0x50000000: ann=f"  ;; 写外设 0x{t:08X}"
        print(f"  0x{ins.address:08X}: {ins.mnemonic:<9} {ins.op_str:<24}{ann}")

# 1) 0x8037e48 完整 (到下一个函数前 0x08038000)
dis(0x08037E48, 0x08038020, "0x8037e48 (PWM 处理, 追踪外设)")
# 2) 新 PWM 区域
dis(0x08039700, 0x08039900, "0x08039700-0x08039900 (含 mov #0x5000 @0x39838)")
EOF_PRINT=None
