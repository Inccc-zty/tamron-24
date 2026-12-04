#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""全固件定位"真正被版本上报/查询代码引用的版本字段"
策略: 全固件反汇编, 收集所有 pc-相对 ldr 引用的数据地址, 检查其内容是否像版本常量"""
import os, sys, re
HERE = os.path.dirname(os.path.abspath(__file__))
import capstone
from capstone.arm_const import ARM_REG_PC

FW = os.path.join(HERE, "F051_24mm_固件明文镜像_STM32.bin")
data = open(FW, "rb").read()
BASE = 0x08000000
md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB)
md.detail = True

# 1) 全固件反汇编, 收集 pc-相对 ldr 的目标地址
refs = {}   # data_addr -> [instr_addr,...]
N = len(data)
for off in range(0, N-2, 2):
    addr = BASE + off
    try:
        insns = list(md.disasm(data[off:off+8], addr, 1))
    except Exception:
        continue
    if not insns: continue
    insn = insns[0]
    if insn.mnemonic.startswith("ldr") or insn.mnemonic.startswith("adr"):
        for op in insn.operands:
            if op.type == capstone.CS_OP_MEM and op.mem.base == ARM_REG_PC:
                tgt = addr + 4 + op.mem.disp
                if 0x08000000 <= tgt < 0x0805F800:
                    refs.setdefault(tgt, []).append(addr)
                break

# 2) 筛选: 被引用数据像是"版本" (4字节窗口含 03 01 02 的规律小值)
def is_versionish(off):
    b = data[off:off+6]
    # 版本编码候选: 03 01 / 01 03 / 03 00 01 / xx xx 03 01 xx xx 等
    cands = [bytes([3,1]), bytes([1,3]), bytes([3,2]), bytes([2,3]),
             bytes([3,0,1]), bytes([0,3,1,0]), bytes([1,0,3,0])]
    return any(b.startswith(c) or c in b for c in cands) or \
           (3 in b[:4] and 1 in b[:4] and all(x<=6 for x in b[:4]))

print("=== 被代码引用的可疑'版本'数据区 ===")
hits = []
for tgt, ins in refs.items():
    fo = tgt - BASE
    if 0 <= fo < N and is_versionish(fo):
        hits.append((tgt, fo, ins))
hits.sort()
for tgt, fo, ins in hits:
    print(f"  data@0x{tgt:08X} (fw 0x{fo:06X}): {data[fo:fo+8].hex()}  被引用处: {[f'0x{a:08X}' for a in ins[:4]]}")

# 3) 特别: 找所有含 03 01 或 3.01 编码、且不在代码段的4字节窗口
print("\n=== 固件内所有 '03 01' 相邻字节(候选版本 minor.major) ===")
for m in re.finditer(b'\x03\x01', data):
    fo = m.start()
    ctx = data[fo-2:fo+4]
    print(f"  @0x{fo:06X}: ...{ctx.hex()}...")
EOF_PRINT=None
