#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""搜索所有 GPIO 输出操作 (写 ODR +0x14 / BSRR +0x18) = 步进马达/线圈输出点"""
import os, sys, re
HERE = os.path.dirname(os.path.abspath(__file__))
import capstone
from capstone.arm_const import ARM_REG_PC

FW = os.path.join(HERE, "F051_24mm_固件明文镜像_STM32.bin")
data = open(FW, "rb").read()
BASE = 0x08000000
md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB)
md.detail = True

# 1) 找 GPIO 基址字面量位置
gpio_const = {}
for pat,name in [(bytes.fromhex("00000048"),"GPIOA"),(bytes.fromhex("00040048"),"GPIOB"),
                 (bytes.fromhex("00080048"),"GPIOC"),(bytes.fromhex("000C0048"),"GPIOD"),
                 (bytes.fromhex("00100048"),"GPIOE"),(bytes.fromhex("00140048"),"GPIOF"),
                 (bytes.fromhex("00180048"),"GPIOG")]:
    for m in re.finditer(re.escape(pat), data):
        gpio_const[BASE+m.start()] = name

# 2) 全反汇编, 找 strb/strh/str 到 [rX, #0x14] (ODR) 或 [rX,#0x18] (BSRR), rX 来自 GPIO 基址
print("=== GPIO 输出操作 (写 ODR/BSRR) ===")
found=[]
N=len(data)
for off in range(0,N-2,2):
    addr=BASE+off
    try: ins=list(md.disasm(data[off:off+6],addr,1))
    except: continue
    if not ins: continue
    i=ins[0]
    if i.mnemonic.startswith("str"):
        for op in i.operands:
            if op.type==capstone.CS_OP_MEM and op.mem.disp in (0x14,0x18):
                found.append((addr,i.mnemonic,i.op_str,op.mem.disp))
print(f"  共 {len(found)} 处:")
for a,m,o,d in found:
    print(f"    0x{a:08X}: {m} {o}  [{'ODR' if d==0x14 else 'BSRR'}]")

# 3) 找加载 GPIO 基址到寄存器后写输出的完整函数 (范围: 基址引用附近的 str #0x14/18)
print("\n=== GPIO 基址引用点 (含常量位置) ===")
print(f"  共 {len(gpio_const)} 个 GPIO 基址常量:")
for t,n in sorted(gpio_const.items()): print(f"    {n} @0x{t:08X}")
EOF_PRINT=None
