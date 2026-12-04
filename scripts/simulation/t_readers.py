#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""t_readers.py — 找所有「读取某个 RAM 地址」的指令

用法: python t_readers.py <addr_hex> [上下文条数]
例:   python t_readers.py 0x20008577

原理：Thumb-2 的 ldr/ldrb/ldrh [rx, #imm] 用字面量池存基址；
     ldr.w rX,[pc,#imm] 直接从字面量池取 32 位值。
     所以：扫全部 ldr，若其字面量池值 == 目标地址，则该指令读了目标。
     同时报告「基址+偏移」形式（str/ldr 的 [rX,#off] 走寄存器）。
"""
import struct
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB, CS_MODE_MCLASS

FW = 'fw_F051_ver03.bin'
BASE = 0x08000000


def main():
    target = int(sys.argv[1], 0) if len(sys.argv) > 1 else 0x20008577
    fw = open(FW, 'rb').read()
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS)
    md.skipdata = True

    hits = []
    for i in md.disasm(fw, BASE):
        if not i.mnemonic.startswith('ldr'):
            continue
        if '[pc' not in i.op_str:
            continue
        try:
            imm = int(i.op_str.split('#')[1].split(']')[0], 0)
        except Exception:
            continue
        la = ((i.address + 4) & ~3) + imm
        if not (BASE <= la < BASE + len(fw) - 3):
            continue
        val = struct.unpack('<I', fw[la - BASE:la - BASE + 4])[0]
        if val == target:
            hits.append((i.address, i.bytes.hex(), i.mnemonic, i.op_str, la))

    print('读取 0x%08X 的 ldr 共 %d 处' % (target, len(hits)))
    for (a, b, mn, op, la) in hits:
        print('  %08X  %-10s %-8s %-28s ; 字面量池@0x%08X' % (a, b, mn, op, la))


if __name__ == '__main__':
    main()
