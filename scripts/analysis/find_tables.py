#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""搜索数据区中 命令分发0x08033A8F / 状态机0x0803B29F / 等函数指针值, 定位跳转表/回调"""
import os, sys, struct
HERE = os.path.dirname(os.path.abspath(__file__))

FW = os.path.join(HERE, "F051_24mm_固件明文镜像_STM32.bin")
data = open(FW, "rb").read()

# 要搜的地址(含thumb位)
targets = {
    0x08033A8F: "命令分发+1",
    0x0803B29F: "状态机+1",
    0x0803B6C9: "cmd08+1",
    0x0803B8A7: "结构+1",
    0x08033AF3: "分发内bl目标+1",
}
def find_le32(v):
    pat = struct.pack("<I", v)
    out=[]
    start=0
    while True:
        i=data.find(pat, start)
        if i<0: break
        out.append(i); start=i+1
    return out

for v,name in targets.items():
    locs=find_le32(v)
    print(f"{name} 0x{v:08X}: {[hex(x) for x in locs] if locs else '无'}")
EOF_PRINT=None
