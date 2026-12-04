#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""1) 找调用主状态机0x0803B29E的地方 2) 反汇编关键子函数 0x803aaec/0x803a944/0x803aa68"""
import os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
import capstone
from capstone.arm_const import ARM_REG_PC

FW = os.path.join(HERE, "F051_24mm_固件明文镜像_STM32.bin")
data = open(FW, "rb").read()
BASE = 0x08000000
md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB)
md.detail = True

# 1) 全反汇编找 bl 0x0803b29e (需奇数/偶数位)
def find_calls(target):
    calls=[]
    N=len(data)
    for off in range(0, N-4, 2):
        addr=BASE+off
        try: ins=list(md.disasm(data[off:off+4], addr, 1))
        except: continue
        if ins and ins[0].mnemonic=="bl":
            # 解析 bl 目标
            try:
                dst=ins[0].operands[0].imm
                if (dst & ~1)==target: calls.append((addr, dst))
            except: pass
    return calls

print("=== 调用 0x0803B29E 的地方 ===")
for a,d in find_calls(0x0803B29E): print(f"  0x{a:08X}: bl -> 0x{d:08X}")

print("\n=== 调用 0x0803B690 (状态机前调用) 的地方 ===")
for a,d in find_calls(0x0803B690): print(f"  0x{a:08X}: bl -> 0x{d:08X}")

# 2) 反汇编关键子函数
print("\n=== 0x0803AAEC (带r1参数的马达函数, @0x38E调r1=1 / @0x3EA调r1=0xa) ===")
code=data[0x03AAEC-0x10:0x03AAEC+0x60]
for ins in md.disasm(code, 0x0803AAEC-0x10):
    tgt=""
    for op in ins.operands:
        if op.type==capstone.CS_OP_MEM and op.mem.base==ARM_REG_PC: tgt=f"  ; ->0x{ins.address+4+op.mem.disp:08X}"
    print(f"  0x{ins.address:08X}: {ins.mnemonic:<9} {ins.op_str:<24}{tgt}")
EOF_PRINT=None
