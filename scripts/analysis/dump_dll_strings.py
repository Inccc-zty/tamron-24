#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""提取 FirmwareUpdaterImg.dll / exe 中版本相关字符串, 找工具读版本的方式"""
import os, re

HERE = os.path.dirname(os.path.abspath(__file__))
DLL = os.path.join(HERE, "更新固件_v3.04", "官方更新工具", "FirmwareUpdaterImg.dll")
EXE = os.path.join(HERE, "更新固件_v3.04", "官方更新工具", "FirmwareUpdaterEgLens.exe")

def strings(b, min_len=4):
    out=[]
    cur=[]
    for x in b:
        if 32<=x<127:
            cur.append(chr(x))
        else:
            if len(cur)>=min_len: out.append("".join(cur))
            cur=[]
    if len(cur)>=min_len: out.append("".join(cur))
    return out

for name, path in [("FirmwareUpdaterImg.dll", DLL), ("FirmwareUpdaterEgLens.exe", EXE)]:
    if not os.path.exists(path):
        print(f"[{name}] 不存在"); continue
    data = open(path, "rb").read()
    print(f"\n===== {name} ({len(data)}B) 版本相关字符串 =====")
    kw = re.compile(r'(?i)ver|version|firm|current|update|fdat|dat|03\.0|4\.0|major|minor|\.ini')
    seen=set()
    for s in strings(data):
        if kw.search(s) and s not in seen and len(s)<80:
            seen.add(s)
            print(f"   {s!r}")
EOF_PRINT=None
