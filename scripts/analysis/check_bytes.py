#!/usr/bin/env python3
# -*- coding: utf-8 -*-
a = open(r"PROJECT_ROOT/F051_24mm_固件明文镜像_STM32.bin","rb").read()
print("延时函数外层循环 @0x3A7F6:", hex(a[0x3A7F6]))
print("延时函数附近 @0x3A7F0-0x3A810:")
for i in range(0x3A7F0, 0x3A810, 4):
    chunk = a[i:i+4]
    print(f"  0x{i:06X}: {chunk.hex(' ')}")
print()
print("版本常量 @0x02DD84:", a[0x02DD84:0x02DD90].hex(' '))
