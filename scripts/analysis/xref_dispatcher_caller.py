#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""找调用命令分发器0x08033A8E的位置，理解命令来源。"""
import os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
import capstone
b = open(os.path.join(HERE, "F051_24mm_固件明文镜像_STM32.bin"), "rb").read()
BASE = 0x08000000
md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB)
md.detail = True

def find_bl_calls(target):
    calls = []
    for off in range(0, len(b)-4, 2):
        addr = BASE + off
        try:
            ins = list(md.disasm(b[off:off+4], addr, 1))
        except:
            continue
        if ins and ins[0].mnemonic == "bl":
            try:
                dst = ins[0].operands[0].imm
                if (dst & ~1) == target:
                    calls.append(addr)
            except:
                pass
    return calls

for tgt, name in [(0x08033A8E, "命令分发器"), (0x0803E996, "字符串输出")]:
    print("\n=== 调用 %s (0x%08X) ===" % (name, tgt))
    for a in find_bl_calls(tgt):
        print("  0x%08X" % a)
