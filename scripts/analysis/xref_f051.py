#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""F051 固件字符串交叉引用分析 - 定位光圈控制代码"""
import re, struct, os, sys
import capstone

FW = os.path.join(os.path.dirname(os.path.abspath(__file__)), "F051_24mm_固件明文镜像_STM32.bin")
acc = open(FW, "rb").read()
BASE = 0x08000000  # Flash 映射基址

def off_to_va(off):
    return BASE + off
def va_to_off(va):
    return va - BASE

# ============ 1. 定位关键字符串及其运行时地址 ============
targets = {
    "AMP_A_Gain": b"Can_not_AMP_AGainSelect",
    "AMP_B_Gain": b"Can_not_AMP_BGainSelect",
    "AMP_Gain":   b"Can_not_AMP_GainSelect",
    "Frame_AB":   b"FrameA=xxxx FrameB=yyyy",
    "ADC_AB":     b"ADC A=xxxx B=yyyy",
    "frames_err": b"a_lot_of_frames_err",
    "Init":       b"Init",
}
print("=== 关键字符串地址 ===")
str_addrs = {}
for name, s in targets.items():
    off = acc.find(s)
    if off >= 0:
        str_addrs[name] = off_to_va(off)
        print(f"  {name:12s} 文件偏移 0x{off:06X}  VA 0x{off_to_va(off):08X}  '{s.decode()}'")
    else:
        print(f"  {name:12s} 未找到!")

# ============ 2. 扫描代码区的 Thumb 指令，找 PC-relative 加载 ============
# Thumb LDR Rd,[PC,#imm] : 编码 01001 Rd imm8, 地址 = (PC & ~3) + imm*4
# 但 PC 在 Thumb 中 = 当前指令地址+4。更稳做法：全量反汇编，解析每条指令的操作数。
print("\n=== 反汇编全部代码区，查找引用目标字符串的指令 ===")
code_end = min(va_to_off(x) for x in str_addrs.values())  # 字符串区之前都是代码/数据
# 代码区大致 0x100 - 0x4D000
md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB)
md.detail = True

# 扫描范围：0x100 到字符串区起点
scan_start = 0x100
scan_end = min(str_addrs.values()) if str_addrs else 0x50000
scan_end = va_to_off(scan_end)
print(f"扫描代码区: 0x{scan_start:06X} - 0x{scan_end:06X} ({scan_end-scan_start} bytes)")

refs = {name: [] for name in str_addrs}
# 用线性扫描 + 指令解析
for off in range(scan_start, scan_end - 4):
    # 只处理可能是指令的位置，尝试反汇编单条
    code = acc[off:off+4]
    try:
        ins = next(md.disasm(code, BASE+off, 1))
    except StopIteration:
        continue
    # 检查操作数是否含目标字符串地址
    ops = ins.op_str
    for name, va in str_addrs.items():
        # 字符串地址作为立即数出现在操作数
        if ('0x%x' % va) in ops.replace('L', 'l').replace('X', 'x').replace('0x%08x'%va, '') or (hex(va) in ops) or ('#0x%x'%va) in ops or ('0x%x'%va) in ops:
            refs[name].append((off, ins.mnemonic, ops))
# 更可靠的匹配：解析指令隐式操作数
print("\n=== 直接匹配结果 ===")
for name in refs:
    if refs[name]:
        print(f"  {name}: {refs[name][:10]}")

# ============ 3. 更稳健：解析 Thumb 立即数池加载 ============
# 找 literal pool 中的字符串地址（4字节对齐的数据区里出现该 VA）
print("\n=== 查找 literal pool 中的字符串地址引用 ===")
for name, va in str_addrs.items():
    # 搜索 4 字节小端 VA 在代码区的出现
    va_le = struct.pack("<I", va)
    hits = [m.start() for m in re.finditer(re.escape(va_le), acc[0x100:scan_end])]
    if hits:
        print(f"  {name} (VA 0x{va:08X}): literal pool 引用 {len(hits)} 处: {[hex(0x100+h) for h in hits[:8]]}")
    else:
        print(f"  {name}: 未在 literal pool 直接找到（可能用 MOVW/MOVT）")
EOF_PRINT = None
