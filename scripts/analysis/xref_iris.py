#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""1)xref 命令分发0x08033A8E 2)xref 结构0x0803B8A6 3)搜光圈字符串"""
import os, sys, re
HERE = os.path.dirname(os.path.abspath(__file__))
import capstone
from capstone.arm_const import ARM_REG_PC

FW = os.path.join(HERE, "F051_24mm_固件明文镜像_STM32.bin")
data = open(FW, "rb").read()
BASE = 0x08000000
md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB)
md.detail = True

def find_bl_calls(target):
    calls=[]; N=len(data)
    for off in range(0, N-4, 2):
        addr=BASE+off
        try: ins=list(md.disasm(data[off:off+4], addr, 1))
        except: continue
        if ins and ins[0].mnemonic=="bl":
            try:
                dst=ins[0].operands[0].imm
                if (dst&~1)==target: calls.append(addr)
            except: pass
    return calls

# 1) 谁调用命令分发 0x08033A8E
print("=== 调用命令分发 0x08033A8E 的地方 ===")
for a in find_bl_calls(0x08033A8E): print(f"  0x{a:08X}")

# 2) 谁引用结构 0x0803B8A6 (状态机 r8) - pc相对ldr
print("\n=== 引用结构 0x0803B8A6 附近 (0x0803B8A0-0x0803B8B0) 的代码 ===")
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
            if 0x0803B8A0<=tgt<=0x0803B8C0:
                found.append((addr,tgt,i.mnemonic,i.op_str))
for a,t,m,o in sorted(found): print(f"  0x{a:08X}: {m} {o} -> 0x{t:08X}")

# 3) 搜光圈相关字符串
print("\n=== 搜索光圈/曝光字符串 ===")
kw = [b"IRIS", b"iris", b"APER", b"APERT", b"AV", b"F_NO", b"fno", b"EXP", b"diaphragm", b"blade"]
for k in kw:
    locs=[m.start() for m in re.finditer(re.escape(k), data)]
    if locs: print(f"  {k!r}: {[hex(x) for x in locs[:8]]}")
EOF_PRINT=None
