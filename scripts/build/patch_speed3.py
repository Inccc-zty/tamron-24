#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""用 Keystone 精确汇编 cmp.w r0,#0x64, 生成 slow->fast patch"""
import os
import capstone
from keystone import Ks, KS_ARCH_ARM, KS_MODE_THUMB

FW = os.path.join(os.path.dirname(os.path.abspath(__file__)), "F051_24mm_固件明文镜像_STM32.bin")
acc = open(FW, "rb").read()
BASE = 0x08000000
md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB)
def off(va): return va - BASE

ks = Ks(KS_ARCH_ARM, KS_MODE_THUMB)

# 汇编快速度目标
enc, count = ks.asm("cmp.w r0, #0x64")
new_code = bytes(enc)
ver = " | ".join(f"{i.mnemonic} {i.op_str}" for i in md.disasm(new_code, 0x0803B398))
print(f"Keystone 汇编 cmp.w r0,#0x64 => {new_code.hex().upper()} 反汇编=> {ver}")

# 汇编慢速度原指令对照
enc2, _ = ks.asm("cmp.w r0, #0x1f4")
print(f"Keystone 汇编 cmp.w r0,#0x1f4 => {bytes(enc2).hex().upper()}")

# 当前固件里的原始字节
cur = acc[off(0x0803B398):off(0x0803B398)+4]
print(f"固件当前 @0x0803B398: {cur.hex().upper()}")

# 应用 patch
newbin = bytearray(acc)
newbin[off(0x0803B398):off(0x0803B398)+4] = new_code
out = os.path.join(os.path.dirname(os.path.abspath(__file__)), "F051_speed_mod_slow2fast.bin")
open(out, "wb").write(bytes(newbin))
print(f"\n已生成: {out} ({len(newbin)} bytes)")

# 修改区对比
print("修改区 0x3B394-0x3B39C:")
print(f"  原始: {acc[off(0x0803B394):off(0x0803B39C)].hex().upper()}")
print(f"  修改: {bytes(newbin[off(0x0803B394):off(0x0803B39C)]).hex().upper()}")
diff = [hex(i) for i in range(len(acc)) if acc[i]!=newbin[i]]
print(f"共 {len(diff)} 个字节差异: {diff}")

# 验证修改后指令语义正确
print("\n修改后 0x0803B398 反汇编:")
for i in md.disasm(newbin[off(0x0803B398):off(0x0803B398)+8], 0x0803B398):
    print(f"  0x{i.address:08X}: {i.mnemonic} {i.op_str}")
EOF_PRINT = None
