#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""在本地 F051 固件里搜延时函数特征:
   内层循环 0x3E8=1000, 外层循环 0x14=20
"""
import struct

data = open(r"PROJECT_ROOT/F051_24mm_固件明文镜像_STM32.bin","rb").read()
print(f"固件大小: {len(data)}B")

# 搜 0x3E8 的各种编码:
# 1) mov.w rX, #0x3E8  (Thumb-2 32位指令)
#    mov.w rd, #imm16 编码: f04f X800 + imm16
#    实际: f0 4f rd 08 XX XX (little endian)
print("\n=== 搜 mov.w rX, #0x3E8 (1000) ===")
for i in range(0, len(data)-4, 2):
    # Thumb-2 mov.w: f04f X0XX (high) + low halfword
    h0 = struct.unpack_from("<H", data, i)[0]
    if (h0 & 0xFBF0) == 0xF04F:  # mov.w encoding
        h1 = struct.unpack_from("<H", data, i+2)[0]
        imm4 = (h0 >> 0) & 0xF
        imm3 = (h1 >> 12) & 0x7
        imm8 = h1 & 0xFF
        imm16 = (imm4 << 12) | (imm3 << 8) | imm8
        if imm16 == 0x3E8:
            print(f"  @0x{i:06X} (RAM 0x{i+0x08000000:08X}): mov.w r?, #1000")

# 搜 0x14=20 的 movs: 14 2x (movs rX, #0x14)
print("\n=== 搜 movs rX, #0x14 (20) ===")
for i in range(0, len(data)-2, 2):
    h = struct.unpack_from("<H", data, i)[0]
    if (h & 0xFF00) == 0x2400 and (h & 0xFF) == 0x14:
        print(f"  @0x{i:06X} (RAM 0x{i+0x08000000:08X}): {data[i:i+2].hex(' ')} movs r{(h>>8)&7}, #20")

# 搜 0x3E8 作为 16位立即数直接出现 (大小端)
print("\n=== 搜 0x03E8 直接值 ===")
for pat, label in [(b"\xE8\x03", "小端"), (b"\x03\xE8", "大端")]:
    idx = 0
    while True:
        i = data.find(pat, idx)
        if i < 0: break
        print(f"  {label} @0x{i:06X}: {data[i-2:i+4].hex(' ')}")
        idx = i+1
