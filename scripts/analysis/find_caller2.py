#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""1) 找命令分发 0x08033A8E 的调用者(movw/movt 0x08033A8F) 2) 找步进相序表 3) 找 cmd07/cmd08 的 PWM 结构对应外设"""
import os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
import capstone
from capstone.arm_const import ARM_REG_PC

FW = os.path.join(HERE, "F051_24mm_固件明文镜像_STM32.bin")
data = open(FW, "rb").read()
BASE = 0x08000000
md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB)
md.detail = True

# 1) 找 movw #0x33A8 或 movw/movt 组合 = 0x08033A8F
print("=== 找加载 0x08033A8F 的 movw/movt ===")
N=len(data)
for off in range(0,N-4,2):
    addr=BASE+off
    try: ins=list(md.disasm(data[off:off+6],addr,1))
    except: continue
    if not ins: continue
    i=ins[0]
    if i.mnemonic in ("movw","movt","mov.w"):
        try:
            v=i.operands[1].imm
            if v==0x33A8 or v==0x0803 or v==0x33A8|0x08030000 or v==0x33A9:
                print(f"  0x{addr:08X}: {i.mnemonic} {i.op_str}")
        except: pass

# 2) 反汇编 0x08033A58 周边, 看命令分发的调用上下文 (cmd 0/1/3/4)
print("\n=== 0x08033A20-0x08033A90 (命令分发前的小函数) ===")
for ins in md.disasm(data[0x033A20:0x033A90], 0x08033A20):
    ann=""
    for op in ins.operands:
        if op.type==capstone.CS_OP_MEM and op.mem.base==ARM_REG_PC: ann=f"  ;; ->0x{ins.address+4+op.mem.disp:08X}"
    print(f"  0x{ins.address:08X}: {ins.mnemonic:<9} {ins.op_str:<24}{ann}")

# 3) 步进相序: 在数据区找 4x2 相序表 (小值 0/1/2/4/8 循环)
print("\n=== 候选步进相序表 (4 个连续小值 0-15) ===")
cands=0
for off in range(0,N-8):
    vals=[data[off+i] for i in range(4)]
    if all(v<16 for v in vals) and len(set(vals))>=3 and vals!=list(range(4)):
        # 只打印位于明显数据区且非递增的
        if off>0x30000:
            print(f"  0x{off:06X}: {vals}")
            cands+=1
            if cands>20: break
EOF_PRINT=None
