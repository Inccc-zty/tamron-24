#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""核实 v5.01 明文固件相对官方基线的改动"""
import os
HERE = os.path.dirname(os.path.abspath(__file__))
official=os.path.join(HERE,"F051_24mm_固件明文镜像_STM32.bin")
mod=os.path.join(HERE,"F051_speed_mod_slow2fast_v501.bin")
a=open(official,"rb").read(); b=open(mod,"rb").read()
print(f"官方 {len(a)}B vs v5.01 {len(b)}B")
diffs=[]
n=min(len(a),len(b))
for i in range(n):
    if a[i]!=b[i]:
        if not diffs or diffs[-1][1]+1!=i: diffs.append([i,i])
        else: diffs[-1][1]=i
print(f"差异字节: {sum(d[1]-d[0]+1 for d in diffs)}, 簇: {len(diffs)}")
for st,en in diffs:
    print(f"  @0x{st:06X}-0x{en:06X}: 官方[{a[st:en+1].hex().upper()}] -> v5[{b[st:en+1].hex().upper()}]")
# 版本常量
print("v5 版本常量:")
for off,lab in [(0x02DD84,"v1"),(0x02DD88,"v2"),(0x02DD8C,"v3")]:
    print(f"  @0x{off:06X}: {b[off:off+4].hex()} major={b[off+1]} minor={b[off+2]} (Ver.{b[off+1]}.{b[off+2]:02d})")
EOF_PRINT=None
