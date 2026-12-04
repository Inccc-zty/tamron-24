#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""确认 cmd07/cmd08 结构归属: dump 指针值 0x0803B8A6/0x0803B8A4 及 PWM 结构"""
import os, sys, struct
HERE = os.path.dirname(os.path.abspath(__file__))
import capstone
from capstone.arm_const import ARM_REG_PC

FW = os.path.join(HERE, "F051_24mm_固件明文镜像_STM32.bin")
data = open(FW, "rb").read()
BASE = 0x08000000
md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB)

def rd32(mem):
    off=mem-BASE
    if 0<=off<len(data)-4: return struct.unpack("<I", data[off:off+4])[0]
    return None
def rd16(mem):
    off=mem-BASE
    if 0<=off<len(data)-2: return struct.unpack("<H", data[off:off+2])[0]
    return None

def dump(mem, n, label):
    print(f"=== {label} (0x{mem:08X}) ===")
    for i in range(n):
        v=rd16(mem+i*2)
        print(f"  +0x{i*2:02X} (0x{mem+i*2:08X}): 0x{v:04X} = {v}")
    print()

# cmd07 指针
for name,ptr in [("r8",0x0803B8A6),("r6(r4==0)",0x0803B962),("r6(r4==1)",0x0803BAA8),("r1(0x803b690)",0x0803B8A4)]:
    v=rd32(ptr)
    print(f"[0x{ptr:08X}] -> 0x{v:08X}  ({name})")
print()

# cmd08 结构 0x0803BADC
dump(0x0803BADC, 12, "cmd08 结构 sl=0x0803BADC (值)")
# cmd07 PWM 结构 0x0803B6C4 (由 0x803ab00 写)
dump(0x0803B6C4, 8, "cmd07 PWM 结构 0x0803B6C4")

# 哪个结构在RAM/FLASH
for a in [0x0803BADC,0x0803B6C4]:
    print(f"0x{a:08X} 位于: FLASH")
EOF_PRINT=None
