#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""反汇编固件入口0x08003451, 看启动/校验/版本读取逻辑"""
import os
HERE = os.path.dirname(os.path.abspath(__file__))
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
fw = open(os.path.join(HERE,"F051_24mm_固件明文镜像_STM32.bin"),"rb").read()
BASE = 0x08000000
md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)

# 固件入口 @0x0004 复位向量 = BASE+0x3451
entry = int.from_bytes(fw[4:8],'little')
print(f"复位向量 = 0x{entry:08X} (固件偏移 0x{entry-BASE:04X})")

# 反汇编入口附近
print("\n=== 入口 0x08003440-0x08003600 ===")
for addr in range(entry-0x10, entry+0x100, 2):
    ins = next(md.disasm(fw[addr-BASE:addr-BASE+4], addr))
    print(f"  0x{ins.address:08X}: {ins.mnemonic}\t{ins.op_str}")

# 搜索固件内所有 bootloader 特征: 读取flash/校验相关
print("\n=== 固件内 0x01 23 45 67 (magic) 出现位置 ===")
magic=bytes.fromhex("01234567")
i=0; n=0
while True:
    i=fw.find(magic,i)
    if i<0: break
    print(f"  0x{i:06X}")
    n+=1; i+=1
print(f"  共{n}处")
EOF_PRINT=None
