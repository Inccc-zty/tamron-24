#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""确认 v6.01 基础是官方原版: 对比 v6.01 vs 官方 / vs v5.01, 证明cmd07对焦改动已不存在"""
import os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
def load(n): return open(os.path.join(HERE,n),"rb").read()

official = load("F051_24mm_固件明文镜像_STM32.bin")   # 官方原版
v501     = load("F051_speed_mod_slow2fast_v501.bin")   # v5.01(含cmd07 0x1F4->0x64 + 版本5)
v601     = load("F051_iris_speed_cmd08_v601.bin")      # v6.01(新, 声称基于官方)

print(f"长度: 官方={len(official)} v5.01={len(v501)} v6.01={len(v601)}")
print("\n=== v6.01 vs 官方原版 (应仅4字节: 版本3处+cmd08空循环) ===")
d=[i for i in range(len(official)) if official[i]!=v601[i]]
print(f"差异 {len(d)} 字节:")
for i in d:
    print(f"  0x{i:06X}: 官方={official[i]:02X}  v6.01={v601[i]:02X}")

print("\n=== cmd07对焦改动位置 0x03B399-0x03B39B (官方F5FA7F, v5.01已改F1640F) ===")
print(f"  官方  : {official[0x03B399:0x03B39C].hex()}  (0x1F4, 对焦慢速-未改)")
print(f"  v5.01 : {v501[0x03B399:0x03B39C].hex()}  (0x64, 对焦慢速被改快)")
print(f"  v6.01 : {v601[0x03B399:0x03B39C].hex()}  (0x1F4, 已还原为官方 -> 对焦不受影响)")

print("\n=== cmd08光圈空循环 0x03BAE2 (官方0x4C, v6.01改0x18) ===")
print(f"  官方  : 0x{official[0x03BAE2]:02X}  v6.01: 0x{v601[0x03BAE2]:02X}")

print("\n=== v6.01 是否等于 '官方原版 + 4字节改动' ? ===")
test = bytearray(official)
test[0x02DD85]=0x06; test[0x02DD89]=0x06; test[0x02DD8D]=0x06  # 版本3处
test[0x03BAE2]=0x18                                               # cmd08空循环
print("  匹配:", bytes(test)==v601)
EOF_PRINT=None
