#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""分析 accsy.sum 神秘字段: 0x1a4, 0xe4dd, 0x3e8"""
import zlib, struct, binascii

fw = open(r"PROJECT_ROOT/F051_24mm_固件明文镜像_STM32.bin","rb").read()
print(f"固件大小: {len(fw)} = 0x{len(fw):x}")
print(f"accsy.sum 字段:")
print(f"  [1] CRC32 = 0xb01c5095  (zlib.crc32(fw) = 0x{zlib.crc32(fw)&0xFFFFFFFF:08x})")
print(f"  [2] size  = 0x0005f800  ({len(fw)})")
print(f"  [3]       = 0x000001a4  ({0x1a4})")
print(f"  [4]       = 0x0000e4dd  ({0xe4dd})")
print(f"  [5]       = 0x000003e8  ({0x3e8})")

# 试各种校验
print("\n--- 计算各种校验值 ---")

# CRC16 (多种多项式)
def crc16(data, poly=0x8005, init=0xFFFF):
    crc = init
    for b in data:
        crc ^= b << 8
        for _ in range(8):
            if crc & 0x8000:
                crc = (crc << 1) ^ poly
            else:
                crc <<= 1
            crc &= 0xFFFF
    return crc

for name, poly, init in [
    ("CRC16/CCITT", 0x1021, 0xFFFF),
    ("CRC16/IBM", 0x8005, 0x0000),
    ("CRC16/Modbus", 0x8005, 0xFFFF),
    ("CRC16/X25", 0x1021, 0xFFFF),
]:
    c = crc16(fw, poly, init)
    print(f"  {name}: 0x{c:04x} ({c})")

# 简单 sum
s = sum(fw) & 0xFFFF
print(f"  sum16: 0x{s:04x} ({s})")
s32 = sum(fw) & 0xFFFFFFFF
print(f"  sum32: 0x{s32:08x} ({s32})")

# Adler32
import zlib
a = zlib.adler32(fw) & 0xFFFFFFFF
print(f"  adler32: 0x{a:08x}")

# 0x3e8 = 1000 是什么?
print(f"\n--- 0x3e8 = 1000 ---")
print(f"  固件大小/1000 = {len(fw)/1000}")
print(f"  固件扇区数(2KB) = {len(fw)/2048}")
print(f"  固件扇区数(1KB) = {len(fw)/1024}")

# 0xe4dd = 58589 是什么?
print(f"\n--- 0xe4dd = 58589 ---")
# 可能是前 N 字节的 CRC16?
for n in [256, 512, 1024, 2048, 4096]:
    c = crc16(fw[:n])
    print(f"  CRC16(fw[:{n}]) = 0x{c:04x}")

# 可能是 mtime?
# tar mtime = 1645431177 = 2022-02-21
import datetime
mt = 1645431177
print(f"\ntar mtime: {mt} = {datetime.datetime.fromtimestamp(mt)}")

# 0xe4dd 会不会是时间的一部分?
# 2022-02-21 的 unix timestamp 大约 1645431177
# 低 16 位 = 1645431177 & 0xFFFF = 0x{1645431177 & 0xFFFF:04x}
print(f"  mtime & 0xFFFF = 0x{mt & 0xFFFF:04x}")

# 也许 0x1a4 和 0x3e8 是文件系统相关参数?
# cramfs size = 126976 = 0x1F000
# firmware tar size = 394752 = 0x60600
print(f"\n--- 其他大小 ---")
print(f"  cramfs size = 0x1F000 = {0x1F000}")
print(f"  tar size = 0x60600 = {0x60600}")
print(f"  header size = 0x200 = {0x200}")
