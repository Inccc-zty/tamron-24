#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""找命令分发0x08033A8E的调用者(函数指针) + 搜GPIO马达驱动(写ODR/BSRR)"""
import os, sys, re
HERE = os.path.dirname(os.path.abspath(__file__))
import capstone
from capstone.arm_const import ARM_REG_PC

FW = os.path.join(HERE, "F051_24mm_固件明文镜像_STM32.bin")
data = open(FW, "rb").read()
BASE = 0x08000000
md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB)
md.detail = True

# 1) 找引用 0x08033A8E / 0x0803B29E 作为数据的代码(ldr/adr), 以及函数指针表中
print("=== 引用 0x08033A8E (命令分发) 的地方 ===")
found=[]
N=len(data)
for off in range(0,N-2,2):
    addr=BASE+off
    try: ins=list(md.disasm(data[off:off+8],addr,1))
    except: continue
    if not ins: continue
    i=ins[0]
    for op in i.operands:
        if op.type==capstone.CS_OP_MEM and op.mem.base==ARM_REG_PC:
            tgt=addr+4+op.mem.disp
            if tgt==0x08033A8E: found.append((addr,i.mnemonic,i.op_str))
for a,m,o in found: print(f"  0x{a:08X}: {m} {o}")
if not found: print("  (无 pc相对引用)")

# 2) 搜索 GPIO 基址引用(马达/光圈 GPIO)
print("\n=== 引用 GPIO 基址 (0x48000000-0x48001C00) 的代码 ===")
gpio=[]
for off in range(0,N-2,2):
    addr=BASE+off
    try: ins=list(md.disasm(data[off:off+8],addr,1))
    except: continue
    if not ins: continue
    i=ins[0]
    for op in i.operands:
        if op.type==capstone.CS_OP_MEM and op.mem.base==ARM_REG_PC:
            tgt=addr+4+op.mem.disp
            if 0x48000000<=tgt<=0x48001C00:
                gpio.append((addr,tgt,i.mnemonic,i.op_str))
gpio.sort(key=lambda x:x[1])
print(f"  {len(gpio)} 处引用, 按 GPIO 地址:")
for a,t,m,o in gpio:
    print(f"    0x{a:08X}: {m} {o} -> GPIO 0x{t:08X}")
EOF_PRINT=None
