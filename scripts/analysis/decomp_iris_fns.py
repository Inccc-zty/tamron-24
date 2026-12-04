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
fns = [
 ("0803a4de cmd0x19 iris", "0x0803a4de"),
 ("0803a53c cmd0x1a iris", "0x0803a53c"),
 ("0803a756 iris", "0x0803a756"),
 ("0803a7d0 iris", "0x0803a7d0"),
]
cmds=["aaa"]
for name,a in fns:
    cmds += ["echo ==== %s ====" % name, "pdc @ %s" % a]
out = r2cmd(cmds)
open(r"PROJECT_ROOT/iris_fns.txt","w",encoding="utf-8").write(out)
print(out)
