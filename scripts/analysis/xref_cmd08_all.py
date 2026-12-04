#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""找 cmd08(0x0803B6C8) 的所有引用：bl 直接调用 + 函数指针表。"""
import os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
import capstone
b = open(os.path.join(HERE, "F051_24mm_固件明文镜像_STM32.bin"), "rb").read()
BASE = 0x08000000
md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB)
md.detail = True

TARGET = 0x0803B6C8

# 1) bl 直接调用
print("=== bl 直接调用 cmd08 ===")
for off in range(0, len(b) - 4, 2):
    addr = BASE + off
    try:
        ins = list(md.disasm(b[off:off+4], addr, 1))
    except:
        continue
    if ins and ins[0].mnemonic == "bl":
        try:
            dst = ins[0].operands[0].imm
            if (dst & ~1) == TARGET:
                print("  0x%08X: bl cmd08" % addr)
        except:
            pass

# 2) 函数指针表：搜索地址常量 (Thumb: TARGET|1 = 0x0803B6C9)
print("\n=== 函数指针表引用 (搜索 0x%08X / 0x%08X) ===" % (TARGET | 1, TARGET))
for val in [TARGET | 1, TARGET]:
    needle = val.to_bytes(4, "little")
    pos = 0
    while True:
        i = b.find(needle, pos)
        if i < 0:
            break
        print("  固件偏移 0x%06X (地址0x%08X): 0x%08X" % (i, BASE + i, val))
        pos = i + 1

# 3) 顺便列出 cmd07(对焦 0x0803B29E) 的函数指针引用，对比
print("\n=== cmd07 对焦(0x0803B29E) 函数指针引用 ===")
for val in [0x0803B29F, 0x0803B29E]:
    needle = val.to_bytes(4, "little")
    pos = 0
    while True:
        i = b.find(needle, pos)
        if i < 0:
            break
        print("  偏移 0x%06X: 0x%08X" % (i, val))
        pos = i + 1
