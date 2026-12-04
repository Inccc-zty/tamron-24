#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""直接扫描指令编码，定位引用字符串字面量池的 ldr（不依赖反汇编起始点）。"""
import os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
b = open(os.path.join(HERE, "F051_24mm_固件明文镜像_STM32.bin"), "rb").read()
BASE = 0x08000000

def find_ldr_to_pool(P, scan=0x2000):
    """找 ldr [pc,#x] 目标=P 的指令地址。"""
    Poff = P - BASE
    refs = []
    start = max(0, Poff - scan)
    for off in range(start, Poff - 2, 2):
        h1 = int.from_bytes(b[off:off+2], "little")
        h2 = int.from_bytes(b[off+2:off+4], "little")
        addr = BASE + off
        aligned = (addr + 4) & ~3
        # 32位 LDR.W literal: h1=0xF8DF(U=1) 或 0xF85F(U=0)
        if h1 in (0xF8DF, 0xF85F):
            rt = (h2 >> 12) & 0xF
            imm12 = h2 & 0xFFF
            tgt = aligned + imm12 if h1 == 0xF8DF else aligned - imm12
            if tgt == P:
                refs.append((addr, "ldr.w r%d,[pc,#0x%X]" % (rt, imm12)))
        # 16位 LDR literal: 01001 Rt imm8
        if (h1 & 0xF800) == 0x4800:
            rt = h1 & 0x7
            imm8 = (h1 >> 6) & 0xFF
            tgt = aligned + imm8 * 4
            if tgt == P:
                refs.append((addr, "ldr r%d,[pc,#0x%X]" % (rt, imm8 * 4)))
    return refs

pools = {
    "Welcome ADJUST MODE": 0x080439F8,
    "Don't Write Version": 0x080437DC,
    "E 24mm F2.8 F051": 0x0803DA18,
}
for name, P in pools.items():
    print("\n[%s] 字面量池@0x%08X" % (name, P))
    for a, d in find_ldr_to_pool(P):
        print("   引用 @0x%08X: %s" % (a, d))
