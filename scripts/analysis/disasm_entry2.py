#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""确认固件加载基址 + 反汇编启动入口(Thumb正确对齐)"""
import os
HERE = os.path.dirname(os.path.abspath(__file__))
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
fw = open(os.path.join(HERE,"F051_24mm_固件明文镜像_STM32.bin"),"rb").read()
BASE = 0x08000000
md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)

# 复位向量 (去bit0)
entry = int.from_bytes(fw[4:8],'little') & ~1
print(f"复位向量实际入口 = 0x{entry:08X} (固件偏移 0x{entry-BASE:04X})")

# 偏移0x3450附近原始字节
print("\n=== 固件偏移 0x3440-0x34A0 原始字节 ===")
for off in range(0x3440,0x34A0,16):
    print(f"  0x{off:04X}: {' '.join(f'{x:02X}' for x in fw[off:off+16])}")

# 反汇编入口(Thumb, 偶数地址)
print("\n=== 反汇编 0x08003450-0x08003580 ===")
start = entry
for addr in range(start, start+0x130, 2):
    code=fw[addr-BASE:addr-BASE+4]
    ins=next(md.disasm(code, addr), None)
    if ins: print(f"  0x{ins.address:08X}: {ins.mnemonic}\t{ins.op_str}")

# 检查向量表里的地址是否都指向固件内 (基址校验)
print("\n=== 向量表前8个向量 ===")
for i in range(8):
    v=int.from_bytes(fw[i*4:i*4+4],'little')
    print(f"  [0x{i*4:X}] = 0x{v:08X}  (固件内偏移 0x{v-0x08000000:X})")
EOF_PRINT=None
