#!/usr/bin/env python3
# -*- coding: utf-8 -*-
import subprocess
R2 = r"PROJECT_ROOT/tools\radare2\radare2-6.2.2-w64\bin\radare2.exe"
FW = r"PROJECT_ROOT/F051_24mm_固件明文镜像_STM32.bin"
def r2cmd(cmds):
    args=[R2,"-q","-b","16","-a","arm","-m","0x08000000","-e","bin.cache=true","-e","scr.color=0"]
    for c in cmds: args+=["-c",c]
    args.append(FW)
    r=subprocess.run(args,capture_output=True,text=True,encoding="utf-8",errors="replace")
    return r.stdout
out = r2cmd([
    "aaa",
    "echo === list motor-module functions 0x08037600-0x08037f00 ===",
    "afl @ 0x08037660",
    "echo === DECOMP fcn.08037660 ===",
    "pdc @ 0x08037660",
    "echo === DECOMP fcn.080376c6 ===",
    "pdc @ 0x080376c6",
])
open(r"PROJECT_ROOT/motor_mod_1.txt","w",encoding="utf-8").write(out)
print(out)
