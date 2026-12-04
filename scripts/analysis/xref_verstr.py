#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""找固件中型号/版本字符串的代码引用, 定位版本处理逻辑"""
import os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
import capstone
from capstone.arm_const import ARM_REG_PC

FW = os.path.join(HERE, "F051_24mm_固件明文镜像_STM32.bin")
data = open(FW, "rb").read()
BASE = 0x08000000
md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB)
md.detail = True

# 目标字符串的 flash 地址
targets = {
    "AF051SF000  ": 0x04DEE0,
    "Welcome to AF051SF ADJUST MODE!!(*^0^*)": 0x04DB14,
    "Don't Write the Version. ": 0x04DCF0,
}
# 字符串的 flash 地址(偏移) -> 内存地址
tgt_mem = {addr: 0x08000000+addr for addr in targets.values()}

# 全固件反汇编找 ldr pc 相对引用这些地址
print("=== 引用字符串常量的代码 ===")
refs_found = {name: [] for name in targets}
N = len(data)
for off in range(0, N-2, 2):
    addr = BASE+off
    try:
        insns = list(md.disasm(data[off:off+8], addr, 1))
    except Exception:
        continue
    if not insns: continue
    insn = insns[0]
    if insn.mnemonic.startswith("ldr") or insn.mnemonic.startswith("adr"):
        for op in insn.operands:
            if op.type==capstone.CS_OP_MEM and op.mem.base==ARM_REG_PC:
                tgt = addr+4+op.mem.disp
                for name, mem in tgt_mem.items():
                    if tgt == mem or (mem-4 <= tgt <= mem+8):
                        refs_found[name].append(addr)
                break

for name, addr in targets.items():
    mem = 0x08000000+addr
    print(f"  {name!r} @0x{mem:08X}: 引用处 {[f'0x{a:08X}' for a in refs_found[name]]}")

# 反汇编 'Don't Write the Version.' 所在函数(往前找函数头) + 附近版本逻辑
print("\n=== 反汇编 0x0804D800-0x0804DF20 (含三个字符串区域) ===")
code = data[0x04D800:0x04DF20]
for insn in md.disasm(code, BASE+0x04D800):
    print(f"  0x{insn.address:08X}: {insn.mnemonic:<9} {insn.op_str}")
EOF_PRINT=None
