#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""dump UFU 所有块(DATV/PROV/UDID/FDAT/DEND)内容, 找工具读版本的来源"""
import os, struct, io
HERE = os.path.dirname(os.path.abspath(__file__))

for fname in ["FirmwareData_user_AF051SF_LENS_B0202_M0301.dat",
              "FirmwareData_user_AF051SF_LENS_B0202_M0301_MOD.dat"]:
    path = os.path.join(HERE, fname)
    data = open(path, "rb").read()
    print("="*70)
    print(f"=== {fname} ({len(data)}B) ===")
    print(f"魔数: {data[:8]}")
    o=8
    while o < len(data):
        (L,)=struct.unpack_from(">I", data, o)
        c=data[o+4:o+8]; d=data[o+8:o+8+L]
        print(f"\n  [块 {c.decode()} @0x{o:X} len={L}]")
        # 十六进制 + ascii
        hexs = " ".join(f"{b:02X}" for b in d[:48])
        asc = "".join(chr(b) if 32<=b<127 else "." for b in d[:48])
        print(f"     hex: {hexs}")
        print(f"     asc: {asc}")
        # 若含可打印字符串, 显示
        s=""; strs=[]
        for b in d:
            if 32<=b<127: s+=chr(b)
            else:
                if len(s)>=2: strs.append(s)
                s=""
        if len(s)>=2: strs.append(s)
        if strs:
            print(f"     字符串: {strs[:10]}")
        o+=8+L
EOF_PRINT=None
