#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""t_pcref.py — 找「哪条指令通过 ldr [pc,#imm] 加载了某个地址」

用途：字段 X 的字面量池位置已知，但要找"谁在读 X"。
     直接扫 ldr [pc,#imm] 并算出目标地址，比猜函数边界可靠。

用法: python t_pcref.py 20007E70
"""
import struct
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB, CS_MODE_MCLASS

FW = 'fw_F051_ver03.bin'
BASE = 0x08000000


def main():
    if len(sys.argv) < 2:
        print(__doc__)
        return
    target = int(sys.argv[1], 16)
    fw = open(FW, 'rb').read()
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS)
    md.skipdata = True

    # 第一步：字面量池里哪些位置的值等于 target
    pool = set()
    for off in range(0, len(fw) - 4, 4):
        if struct.unpack('<I', fw[off:off + 4])[0] == target:
            pool.add((BASE + off) & ~3)

    # 第二步：哪些 ldr [pc,#imm] 指向这些池位置
    hits = []
    for i in md.disasm(fw, BASE):
        if not i.mnemonic.startswith('ldr') or '[pc' not in i.op_str:
            continue
        try:
            imm = int(i.op_str.split('#')[1].split(']')[0], 0)
        except Exception:
            continue
        la = ((i.address + 4) & ~3) + imm
        if la in pool:
            hits.append((i.address, i.mnemonic, i.op_str, la))

    print('字段 0x%08X：字面量池命中 %d 处' % (target, len(pool)))
    for p in sorted(pool):
        print('   池位置 %08X' % p)
    print()
    print('读取它的指令 %d 条:' % len(hits))
    for a, m, o, la in hits:
        print('   %08X  %-8s %-28s  \u2192 %08X' % (a, m, o, la))
    print()
    print('RESULT readers=%d' % len(hits))


if __name__ == '__main__':
    main()
