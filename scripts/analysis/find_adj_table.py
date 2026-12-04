#!/usr/bin/env python3
# -*- coding: utf-8 -*-
import struct
FW = r"PROJECT_ROOT/F051_24mm_固件明文镜像_STM32.bin"
data = open(FW,"rb").read()
BASE = 0x08000000

def ptrs_to(addr):
    pat = struct.pack("<I", addr)
    hits=[]; s=0
    while True:
        i=data.find(pat,s)
        if i<0: break
        hits.append(BASE+i); s=i+1
    return hits

# IRADJ group header (PS) and each subcommand string
addrs = {
 "IRADJ_PS 0x08047f88":0x08047f88,
 "IRADJ_MV 0x08047fa4":0x08047fa4,
 "IRADJ_RS 0x08048014":0x08048014,
 "FCADJ_PS 0x08047c78":0x08047c78,
 "FCADJ_MV 0x08047c94":0x08047c94,
}
for name,a in addrs.items():
    print(name, "-> pointers at:", ", ".join("0x%08X"%h for h in ptrs_to(a)))
