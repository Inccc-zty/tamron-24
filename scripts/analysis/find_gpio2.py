#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""搜索固件中 GPIO 基址常量(0x48001400 GPIOF / 0x48000800 GPIOC)及其引用"""
import os, sys, re
HERE = os.path.dirname(os.path.abspath(__file__))
import capstone
from capstone.arm_const import ARM_REG_PC

FW = os.path.join(HERE, "F051_24mm_固件明文镜像_STM32.bin")
data = open(FW, "rb").read()
BASE = 0x08000000
md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB)
md.detail = True

# 1) 数据区找 GPIO 基址常量(LE 4字节)
targets = {
    "GPIOF 0x48001400": bytes.fromhex("00140048"),
    "GPIOC 0x48000800": bytes.fromhex("00080048"),
    "GPIOB 0x48000400": bytes.fromhex("00040048"),
    "GPIOA 0x48000000": bytes.fromhex("00000048"),
    "GPIOD 0x48000C00": bytes.fromhex("000C0048"),
    "GPIOE 0x48001000": bytes.fromhex("00100048"),
    "GPIOG 0x48001800": bytes.fromhex("00180048"),
}
print("=== 固件中 GPIO 基址常量位置 ===")
addr_to_name = {}
for name, pat in targets.items():
    for m in re.finditer(re.escape(pat), data):
        fo = m.start(); mem = BASE+fo
        addr_to_name[mem] = name
        print(f"  {name}: fw 0x{fo:06X} (mem 0x{mem:08X})")

# 2) 找引用这些常量(作为数据)的代码 - pc相对ldr
print("\n=== 引用 GPIO 基址常量的代码 (pc相对ldr) ===")
if addr_to_name:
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
                if tgt in addr_to_name:
                    found.append((addr,tgt,addr_to_name[tgt],i.mnemonic,i.op_str))
    for a,t,n,m,o in sorted(found):
        print(f"  0x{a:08X}: {m} {o} -> {n} (0x{t:08X})")
    if not found: print("  (无 pc相对引用)")
else:
    print("  (未找到 GPIO 基址常量)")
EOF_PRINT=None
