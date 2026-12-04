#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""确认 0x0803BAE0-0x0803BAE4 的所有 PC相对引用者, 确保改动安全"""
import os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
import capstone
from capstone.arm_const import ARM_REG_PC

b = open(os.path.join(HERE,"F051_24mm_固件明文镜像_STM32.bin"),"rb").read()
BASE=0x08000000
md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB)
md.detail=True

targets=[0x0803BAE0,0x0803BAE2,0x0803BAE4]
refs={t:[] for t in targets}
N=len(b)
for off in range(0,N-4,2):
    addr=BASE+off
    try: ins=list(md.disasm(b[off:off+6],addr,1))
    except: continue
    if not ins: continue
    i=ins[0]
    for op in i.operands:
        if op.type==capstone.CS_OP_MEM and op.mem.base==ARM_REG_PC:
            t=addr+4+op.mem.disp
            if t in targets:
                refs[t].append((addr,i.mnemonic,i.op_str))
for t in targets:
    print(f"0x{t:08X} 被 {len(refs[t])} 处引用:")
    for a,m,o in refs[t]:
        print(f"   0x{a:08X}: {m} {o}")
EOF_PRINT=None
