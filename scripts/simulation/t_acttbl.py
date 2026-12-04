#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""t_acttbl.py — dump 含激活函数指针 0x0802BE7D 的表（0x0804E9D2），找表基址/索引，
并定位谁索引这张表（触发激活的派发器）。

证据性质：静态（ROM 数据 + capstone 索引者扫描）。
"""
import struct
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB, CS_MODE_MCLASS

FW = 'fw_F051_ver03.bin'
BASE = 0x08000000
REF = 0x0804E9D2          # 含 0x0802BE7D 的表项
ACT = 0x0802BE7C


def main():
    fw = open(FW, 'rb').read()
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS)
    md.skipdata = True

    # 1) dump 表项周围窗口，确定表基址
    print('=== 0x0804E980..0x0804EA70 指针表 ===')
    start = 0x0804E980
    for off in range(0, 0x90, 4):
        a = start + off
        v = struct.unpack('<I', fw[a - BASE:a - BASE + 4])[0]
        tag = '  <<< 激活函数!' if (v & ~1) == ACT else ''
        print('  0x%08X: 0x%08X%s' % (a, v, tag))

    # 2) 找表基址候选：从 REF 向左找连续的"合理 ROM 指针"段
    def is_rom_ptr(v):
        return (v & ~1) >= 0x08000000 and (v & ~1) < 0x08060000

    base = REF
    while base - 4 >= 0x08040000:
        pv = struct.unpack('<I', fw[base - 4 - BASE:base - BASE])[0]
        if not is_rom_ptr(pv):
            break
        base -= 4
    print('\n推断表基址 ≈ 0x%08X (含激活函数项的索引 = %d)' % (base, (REF - base) // 4))

    # 3) 找索引者：扫描全镜像找 `ldr rX,[pc,#imm] -> base` 后接 `[rX, rY, lsl #2]` 或 `[rX, rY, lsl #2]` 读取
    tbl_literals = set()
    for a in range(0, len(fw) - 4, 4):
        if struct.unpack('<I', fw[a:a + 4])[0] == base:
            tbl_literals.add(BASE + a)
    print('字面量加载 表基址 0x%08X 的指令处: %s' % (base, ['0x%08X' % x for x in tbl_literals]))

    for la in tbl_literals:
        # 找这条 ldr 所在函数，扫其后的索引读取
        # 简单：在 la 之后 0x200 内找 `ldr.w rZ,[rX, rY, lsl #2]` 或 `ldr rZ,[rX, rY, lsl #2]`
        reg = None
        # 解析 ldr 目标
        i0 = next(md.disasm(fw[la - BASE:la - BASE + 4], la))
        reg = i0.op_str.split(',')[0].strip()
        print('  表基址加载到 %s @0x%08X' % (reg, la))
        # 扫其后
        a = la
        cnt = 0
        while a < la + 0x300 and cnt < 200:
            for i in md.disasm(fw[a - BASE:a - BASE + 8], a):
                if i.mnemonic.startswith('ldr') and reg in i.op_str and 'lsl' in i.op_str:
                    print('    0x%08X: %s %s  (索引读取!)' % (i.address, i.mnemonic, i.op_str))
                a = i.address + i.size
                cnt += 1
                break
            else:
                break


if __name__ == '__main__':
    main()
