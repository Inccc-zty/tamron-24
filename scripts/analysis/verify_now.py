#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""核实当前可刷固件的改动: 是否只有电机速度+版本号两处, 版本号到底是几"""
import os, sys, struct, re
HERE = os.path.dirname(os.path.abspath(__file__))

# 1) 找当前所有 .dat 可刷固件和 .bin 明文固件
dats=[f for f in os.listdir(HERE) if f.lower().endswith(".dat") or f.lower().endswith(".bin")]
print("=== 目录内固件文件 ===")
for f in sorted(dats): print(f"  {f}  ({os.path.getsize(os.path.join(HERE,f))}B)")

# 2) 官方基线: 用 F051_speed_mod_slow2fast_v401.bin 对比官方明文镜像
official=os.path.join(HERE,"F051_24mm_固件明文镜像_STM32.bin")
mod=os.path.join(HERE,"F051_speed_mod_slow2fast_v401.bin")
if os.path.exists(official) and os.path.exists(mod):
    a=open(official,"rb").read(); b=open(mod,"rb").read()
    print(f"\n=== {os.path.basename(official)} vs {os.path.basename(mod)} 逐字节diff ===")
    diffs=[]
    if len(a)!=len(b):
        print(f"  长度不同! {len(a)} vs {len(b)}")
    n=min(len(a),len(b))
    for i in range(n):
        if a[i]!=b[i]:
            # 归簇
            if not diffs or diffs[-1][1]+1!=i:
                diffs.append([i,i,[],[],[]])
            else:
                diffs[-1][1]=i
            diffs[-1][2].append(i)
    print(f"  总差异字节: {sum(len(d[2]) for d in diffs)}, 差异簇: {len(diffs)}")
    for d in diffs:
        st=d[0]
        old=a[st:d[1]+1].hex().upper()
        new=b[st:d[1]+1].hex().upper()
        print(f"  @0x{st:06X}-0x{d[1]:06X}: 官方[{old}] -> MOD[{new}]")

# 3) 版本号到底几: 检查 MOD 固件内版本常量 @0x02DD84/88/8C
if os.path.exists(mod):
    b=open(mod,"rb").read()
    print(f"\n=== MOD 固件版本常量 ===")
    for off,label in [(0x02DD84,"v1"),(0x02DD88,"v2"),(0x02DD8C,"v3")]:
        v=b[off:off+4].hex().upper()
        major=b[off+1]; minor=b[off+2]
        print(f"  @0x{off:06X}: {v} -> major={major}, minor={minor} (Ver.{major}.{minor:02d})")
EOF_PRINT=None
