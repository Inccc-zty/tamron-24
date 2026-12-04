#!/usr/bin/env python3
# -*- coding: utf-8 -*-
import subprocess
R2 = r"PROJECT_ROOT/tools\radare2\radare2-6.2.2-w64\bin\radare2.exe"
FW = r"PROJECT_ROOT/F051_24mm_固件明文镜像_STM32.bin"
def r2cmd(cmds):
    args = [R2, "-q", "-b", "16", "-a", "arm", "-m", "0x08000000", "-e", "bin.cache=true"]
    for c in cmds: args += ["-c", c]
    args.append(FW)
    r = subprocess.run(args, capture_output=True, text=True, encoding="utf-8", errors="replace")
    return r.stdout
out = r2cmd([
    "aaa",
    "echo === xref to iris pool 0x08034576 (NEW, in dispatcher) ===",
    "axt @ 0x08034576",
    "echo === function containing 0x08034576 ===",
    "afi @ 0x08034576",
    "echo === xref to pool 0x0803b6c4 (shared ab00/cmd08) ===",
    "axt @ 0x0803b6c4",
    "echo === xref to pool 0x0803badc (cmd08) ===",
    "axt @ 0x0803badc",
])
print(out)
