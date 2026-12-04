#!/usr/bin/env python3
# -*- coding: utf-8 -*-
import struct, subprocess
R2 = r"PROJECT_ROOT/tools\radare2\radare2-6.2.2-w64\bin\radare2.exe"
FW = r"PROJECT_ROOT/F051_24mm_固件明文镜像_STM32.bin"
data = open(FW,"rb").read(); BASE=0x08000000
# all literal pools containing 0x20007ec0
pat = struct.pack("<I",0x20007ec0); pools=[]; s=0
while True:
    i=data.find(pat,s)
    if i<0: break
    pools.append(BASE+i); s=i+1
print("pools with 0x20007ec0:", ", ".join("0x%08X"%p for p in pools))
def r2cmd(cmds):
    args=[R2,"-q","-b","16","-a","arm","-m","0x08000000","-e","bin.cache=true","-e","scr.color=0"]
    for c in cmds: args+=["-c",c]
    args.append(FW)
    r=subprocess.run(args,capture_output=True,text=True,encoding="utf-8",errors="replace")
    return r.stdout
cmds=["aaa"]
for p in pools:
    cmds += ["echo === xref to pool 0x%08X ===" % p, "axt @ 0x%08X" % p]
print(r2cmd(cmds))
