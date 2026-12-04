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
    "echo === who calls fcn.08034512 ===",
    "axt @ 0x08034512",
    "echo === DECOMPILE fcn.08034512 (iris handler in dispatcher region) ===",
    "pdc @ 0x08034512",
    "echo === raw disasm fcn.08034512 ===",
    "pdf @ 0x08034512",
])
print(out)
