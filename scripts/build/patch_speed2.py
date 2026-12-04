#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""正确编码 0x64 为 Thumb-2 CMP.W, 生成 slow->fast patch"""
import os, struct
import capstone

FW = os.path.join(os.path.dirname(os.path.abspath(__file__)), "F051_24mm_固件明文镜像_STM32.bin")
acc = open(FW, "rb").read()
BASE = 0x08000000
md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB)
md.detail = True
def off(va): return va - BASE

def cmpw_enc(rn, imm):
    """构造 Thumb-2 CMP.W Rd,#imm, 返回4字节(文件序)"""
    # 用 ThumbExpandImm 逆推: 简化 - 只支持 imm<=255 且 i:imm3==0
    assert imm <= 255, "仅支持 imm8 直编码"
    i, imm3, imm8 = 0, 0, imm
    # 半字1: 11110 i 01101 0 Rn | bits: 15-11=11110,10=i,9-5=01101,4=0,3-0=Rn
    h1 = (0b11110 << 11) | (i << 10) | (0b01101 << 5) | (0 << 4) | rn
    # 半字2: bit15=0,14-12=imm3,11=0,10-6=0,7-0=imm8
    h2 = (0 << 15) | (imm3 << 12) | (0 << 11) | (0 << 6) | imm8
    b0 = h1 & 0xFF; b1 = (h1 >> 8) & 0xFF
    b2 = h2 & 0xFF; b3 = (h2 >> 8) & 0xFF
    return bytes([b0, b1, b2, b3])

# 验证编码
for imm in (0x1F4, 0x64):
    if imm <= 255:
        code = cmpw_enc(0, imm)
        out = " | ".join(f"{ins.mnemonic} {ins.op_str}" for ins in md.disasm(code, 0x0803B398))
        print(f"cmp.w r0,#0x{imm:X} 编码={code.hex().upper()} 反汇编=> {out}")

# 手工: 0x1F4 需特殊编码(非直8位). 验证现有指令
cur = acc[off(0x0803B398):off(0x0803B398)+4]
print(f"原始 @0x0803B398: {cur.hex().upper()} -> {[f'{i.mnemonic} {i.op_str}' for i in md.disasm(cur,0x0803B398)]}")

# 生成 patch: 0x1F4(500) -> 0x64(100)
new_code = cmpw_enc(0, 0x64)
ver = " | ".join(f"{i.mnemonic} {i.op_str}" for i in md.disasm(new_code, 0x0803B398))
print(f"Patch 到 @0x0803B398: {new_code.hex().upper()} 反汇编=> {ver}")

# 应用
newbin = bytearray(acc)
newbin[off(0x0803B398):off(0x0803B398)+4] = new_code
out = os.path.join(os.path.dirname(os.path.abspath(__file__)), "F051_speed_mod_slow2fast.bin")
open(out, "wb").write(bytes(newbin))
print(f"已写入修改后固件: {out} ({len(newbin)} bytes)")

# 对比修改区前后 8 字节
print("\n修改区前后对比(文件偏移 0x3B394-0x3B39C):")
print(f"  原始: {acc[off(0x0803B394):off(0x0803B39C)].hex().upper()}")
print(f"  修改: {bytes(newbin[off(0x0803B394):off(0x0803B39C)]).hex().upper()}")
# 确认只改了1条指令(4字节)
diff = [i for i in range(len(acc)) if acc[i]!=newbin[i]]
print(f"共 {len(diff)} 个字节差异, 位置: {[hex(d) for d in diff]}")
EOF_PRINT = None
