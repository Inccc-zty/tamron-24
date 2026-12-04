#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""反汇编 PWM 配置核心 0x802ea44 和 0x8037e48, 确认 0x3000/0x5000/0x7000 是周期(ARR)还是占空比(CCR)
   同时搜索固件所有 PWM 值 mov.w #0x3000/0x5000/0x7000 的出现位置"""
import os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
import capstone
from capstone.arm_const import ARM_REG_PC

FW = os.path.join(HERE, "F051_24mm_固件明文镜像_STM32.bin")
data = open(FW, "rb").read()
BASE = 0x08000000
md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB)
md.detail = True

# 1) 反汇编 0x802ea44 (PWM 配置)
print("=== 0x802ea44 (PWM 配置核心) ===")
for ins in md.disasm(data[0x02EA20:0x02EB00], 0x0802EA20):
    ann=""
    if ins.mnemonic=="bl":
        try: ann=f"  ;; CALL 0x{ins.operands[0].imm&~1:08X}"
        except: pass
    for op in ins.operands:
        if op.type==capstone.CS_OP_MEM and op.mem.base==ARM_REG_PC:
            t=ins.address+4+op.mem.disp; tag=f"0x{t:08X}"
            if 0x40000000<=t<0x50000000: tag+=" [PERIPH]"
            ann=f"  ;; ->{tag}"
    print(f"  0x{ins.address:08X}: {ins.mnemonic:<9} {ins.op_str:<24}{ann}")

# 2) 搜索所有 mov.w #0x3000/0x5000/0x7000 及类似 PWM 值
print("\n=== 搜索 PWM 立即数 (mov.w rX,#0x3000 / 0x5000 / 0x7000 / 0x800) ===")
pwm_vals = {0x3000:"PWM3k",0x5000:"PWM5k",0x7000:"PWM7k",0x800:"0x800",0xccc:"0xccc",0x333:"0x333",0x200:"0x200"}
N=len(data)
for off in range(0,N-4,2):
    addr=BASE+off
    try: ins=list(md.disasm(data[off:off+6],addr,1))
    except: continue
    if not ins: continue
    i=ins[0]
    if i.mnemonic in ("mov.w","movs","movw","mov"):
        try:
            imm=i.operands[1].imm
            if imm in pwm_vals:
                print(f"  0x{addr:08X}: {i.mnemonic} {i.op_str}  ({pwm_vals[imm]})")
        except: pass
EOF_PRINT=None
