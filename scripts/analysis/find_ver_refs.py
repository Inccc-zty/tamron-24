#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""反汇编固件, 找引用版本字段地址(0x0802DD84/88/8C)的代码, 判断镜头从哪读版本"""
import os
HERE = os.path.dirname(os.path.abspath(__file__))
try:
    from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB, CS_MODE_ARM
except ImportError:
    os.system("pip install capstone -q"); from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB, CS_MODE_ARM
fw = open(os.path.join(HERE,"F051_24mm_固件明文镜像_STM32.bin"),"rb").read()
BASE = 0x08000000

targets = [0x0802DD84, 0x0802DD88, 0x0802DD8C]  # 版本字段
# 同时搜索常见引用模式: movw rX,#0xDD84 / movt rX,#0x0802
print("=== 引用版本字段地址的指令 (Thumb) ===")
md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
md.detail = False
for addr in range(0, len(fw)-4, 2):
    code = fw[addr:addr+4]
    for ins in md.disasm(code, BASE+addr):
        for t in targets:
            # movw/movt 立即数可能组合成 0x0802DD84
            if ins.op_str and ('#0x' in ins.op_str):
                s=ins.op_str
                if ('0x2dd8' in s.lower() or '0xdd84' in s.lower() or '0xdd88' in s.lower() or '0xdd8c' in s.lower()):
                    print(f"  0x{ins.address:08X}: {ins.mnemonic}\t{ins.op_str}")
                    break
print("\n=== 版本字段周边数据(0x02DD70-0x02DDA0) ===")
for off in range(0x02DD70,0x02DDA0,16):
    print(f"  0x{off:06X}: {' '.join(f'{x:02X}' for x in fw[off:off+16])}")

# 引用 0x0802DD84 作为字面量(ldr rX,[pc,#imm] -> 常量池)
print("\n=== 常量池中含 0x0802DD84/88/8C 的字面量 ===")
for t in targets:
    lb = t.to_bytes(4,'little')
    i=0
    while True:
        i=fw.find(lb,i)
        if i<0: break
        print(f"  {hex(t)} 字面量出现在 0x{i:06X}")
        i+=1
EOF_PRINT=None
