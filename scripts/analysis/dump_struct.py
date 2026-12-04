#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""dump 配置结构0x0803B962/0x0803BAA8 + 反汇编运动函数0x803b5d4/0x803b632/0x803b690"""
import os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
import capstone
from capstone.arm_const import ARM_REG_PC

FW = os.path.join(HERE, "F051_24mm_固件明文镜像_STM32.bin")
data = open(FW, "rb").read()
BASE = 0x08000000
md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB)
md.detail = True

def dump(mem_start, mem_end, label):
    print(f"=== {label} {hex(mem_start)}-{hex(mem_end)} ===")
    for a in range(mem_start, mem_end, 16):
        row=data[a-BASE:a-BASE+16]
        hexs=' '.join(f"{b:02X}" for b in row)
        asc=''.join(chr(b) if 32<=b<127 else '.' for b in row)
        print(f"  {a:08X}: {hexs:<48} {asc}")

# 两个配置结构
dump(0x0803B960, 0x0803B9E0, "结构 r6(r4==0)")
dump(0x0803BAA8, 0x0803BAD8, "结构 r6(r4==1)")

def dis(mem_start, mem_end, label):
    print(f"\n=== {label} ===")
    for ins in md.disasm(data[mem_start-BASE:mem_end-BASE], mem_start):
        ann=""
        if ins.mnemonic=="bl":
            try: ann=f"  ;; CALL 0x{ins.operands[0].imm&~1:08X}"
            except: pass
        for op in ins.operands:
            if op.type==capstone.CS_OP_MEM and op.mem.base==ARM_REG_PC:
                ann=f"  ;; ->0x{ins.address+4+op.mem.disp:08X}"
        if ins.mnemonic in ("b","beq","bne","bhs","bls","b.w","beq.w","bne.w"):
            try: ann=f"  ;; ->0x{ins.operands[0].imm&~1:08X}"
            except: pass
        print(f"  0x{ins.address:08X}: {ins.mnemonic:<9} {ins.op_str:<24}{ann}")

dis(0x0803B5D4, 0x0803B6C0, "0x803b5d4 (r4==0 运动)")
dis(0x0803B6C8, 0x0803B8A0, "0x803b6c8 (cmd08)")
EOF_PRINT=None
