#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""精确定位 F051 光圈'慢速度'数值(0x1F4)在 bin 中的字节位置, 生成改'快'的 patch 方案"""
import os, struct
import capstone

FW = os.path.join(os.path.dirname(os.path.abspath(__file__)), "F051_24mm_固件明文镜像_STM32.bin")
acc = open(FW, "rb").read()
BASE = 0x08000000
md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB)
md.detail = True

def file_off(va): return va - BASE

print("=== 速度循环区反汇编 (0x0803B38E - 0x0803B3D4) ===")
start = 0x0803B38E; end = 0x0803B3D4
for ins in md.disasm(acc[file_off(start):file_off(end)], start):
    code = acc[file_off(ins.address):file_off(ins.address)+ins.size]
    print(f"0x{ins.address:08X} [{file_off(ins.address):06X}] {code.hex().upper():12s} {ins.mnemonic:9s} {ins.op_str}")

print("\n=== 关键定位: 慢速度外层计数 cmp.w r0,#0x1F4 (500) ===")
# 循环B 头: 0x0803B396 movs r0,#0 ; 0x0803B398 cmp.w r0,#0x1F4
# 快速度: 循环A 0x0803B342 movs r0,#0 ; 0x0803B344 cmp r0,#0x64
# 目标: 把 0x0803B398 的 0x1F4 改为 0x64, 让慢=快
target_va = 0x0803B398
code = acc[file_off(target_va):file_off(target_va)+4]
print(f"慢速度指令 @ 0x{target_va:08X} (文件偏移 0x{file_off(target_va):X}) = {code.hex().upper()}")
# 解析立即数
imm_enc = None
for ins in md.disasm(code, target_va):
    imm_enc = ins.op_str
    print(f"  反汇编: {ins.mnemonic} {ins.op_str}, size={ins.size}")
# 手动解码 Thumb-2 CMP.W r0,#imm: 立即数分布
b0 = code[0]; b1 = code[1]; b2 = code[2]; b3 = code[3]
# 11110 i 01101 0 Rn 0 imm3 0 0 imm8
i_bit = (b1 >> 2) & 1          # b1 bits [2]? 实际: b1=11110 i 01101 0, i=bit10
imm3 = ((b2 >> 4) & 0x7)
imm8 = b3
imm = (i_bit<<11) | (imm3<<8) | imm8
print(f"  解码立即数: i={i_bit} imm3={imm3:#x} imm8={imm8:#x} => imm=0x{imm:X} (= {imm})")

print("\n=== patch 方案: 慢速度 0x1F4(500) -> 0x64(100) ===")
new_imm = 0x64
# 重新编码: 保持指令格式, 只改 imm8 和必要位
# 0x64 = 0b0110_0100, imm3=0b011, imm8=0x64, i=0
# 现有指令: 反汇编看机器码
cur_b = acc[file_off(target_va):file_off(target_va)+4]
print(f"原始 4 字节: {cur_b.hex().upper()}")
# 改后: i=0, imm3=0b011(3), imm8=0x64
i=0; imm3v=0b011; imm8v=0x64
b0n = cur_b[0]  # 0xF0 保持不变(高位11110)
b1n = (cur_b[1] & 0xF3) | (i<<2)   # 清bit2(i), 置i
b2n = (cur_b[2] & 0x8F) | (imm3v<<4) # 清imm3, 置imm3
b3n = imm8v
new_code = bytes([b0n,b1n,b2n,b3n])
print(f"修改 4 字节: {new_code.hex().upper()}  (即 0x{target_va:08X} 处, 文件偏移 0x{file_off(target_va):X})")
# 验证
for ins in md.disasm(new_code, target_va):
    print(f"  修改后反汇编: {ins.mnemonic} {ins.op_str}")

# 也确认快速度循环A的外层计数(对照)
print("\n=== 快速度对照 (循环A) 0x0803B344 ===")
codeA = acc[file_off(0x0803B344):file_off(0x0803B344)+2]
print(f"  循环A cmp r0,#0x64 指令 @0x0803B344 = {codeA.hex().upper()}")

print("\n=== 修改前后总延时对比 ===")
print(f"  循环A(快): 0x64*0x3E8*4 = {0x64*0x3E8*4} 轮")
print(f"  循环B(慢)改前: 0x1F4*0x3E8*4 = {0x1F4*0x3E8*4} 轮")
print(f"  循环B(慢)改后: 0x64*0x3E8*4 = {0x64*0x3E8*4} 轮  (与循环A一致)")

# 写修改后的bin副本
newbin = bytearray(acc)
newbin[file_off(target_va):file_off(target_va)+4] = new_code
out = os.path.join(os.path.dirname(os.path.abspath(__file__)), "F051_speed_mod_slow2fast.bin")
open(out, "wb").write(bytes(newbin))
print(f"\n已生成修改后固件: {out}  ({len(newbin)} bytes)")
EOF_PRINT = None
