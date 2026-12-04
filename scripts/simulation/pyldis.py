#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""pyldis.py — 精确 ARM/Thumb 反汇编 + 字面量池自动解析

解决三个历史问题:
  1. radare2 已不在本机 -> 用 capstone 顶替
  2. r2/手工算术把 8 位地址截断成 7 位, 导致全部地址偏移
  3. Thumb 的 ldr 字面量必须按 (addr+4)&~3 对齐, 手工算十次错九次

用法:
  python pyldis.py 08049444 08049530      # 区间
  python pyldis.py 08049444 60            # 60 条
  python pyldis.py 08049444 60 --x        # 附带字面量解析与交叉引用
"""
import struct
import sys
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB, CS_MODE_MCLASS

FW_CANDIDATES = ['fw_F051_ver03.bin',
                 '更新固件_光圈提速_v2/F051_24_Ver04_iris_fast_v2.bin']
BASE = 0x08000000
_fw = None


def fw():
    global _fw
    if _fw is None:
        _fw = open(FW_CANDIDATES[0], 'rb').read()
    return _fw


def fw_rd32(a):
    o = a - BASE
    if 0 <= o < len(fw()) - 3:
        return struct.unpack('<I', fw()[o:o + 4])[0]
    return None


def fw_rd8(a, n):
    o = a - BASE
    return fw()[o:o + n]


def lit_addr(insn_addr, imm):
    """Thumb-2 ldr.w rX,[pc,#imm] 的字面量地址"""
    return ((insn_addr + 4) & ~3) + imm


def dis(start, count=40, stop=None, show_lit=True):
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS)
    off = start - BASE
    code = fw()[off: off + (stop - start if stop else count * 4 + 16)]
    out = []
    for i in md.disasm(code, start):
        op = i.op_str
        note = ''
        if show_lit and i.mnemonic.startswith('ldr') and '[pc,' in op:
            try:
                imm = int(op.split('#')[1].split(']')[0], 0)
                la = lit_addr(i.address, imm)
                v = fw_rd32(la)
                if v is not None:
                    note = '   ; 0x%08X -> 0x%08X' % (la, v)
            except Exception:
                pass
        out.append('%08X  %-10s %-8s %-30s%s'
                   % (i.address, i.bytes.hex(), i.mnemonic, op, note))
        if len(out) >= count:
            break
    return out


def xref(target_word, lo=0x08000000, hi=0x08060000):
    """找字面量池里等于 target_word 的位置 (Word 对齐)"""
    res = []
    data = fw()
    for a in range(lo, min(hi, BASE + len(data)), 4):
        if struct.unpack('<I', data[a - BASE:a - BASE + 4])[0] == target_word:
            res.append(a)
    return res


def main():
    if len(sys.argv) < 2:
        print(__doc__)
        return
    a = int(sys.argv[1], 16)
    v = sys.argv[2] if len(sys.argv) > 2 else '40'
    xflag = '--x' in sys.argv
    if len(v) > 3:
        lines = dis(a, 4000, int(v, 16))
    else:
        lines = dis(a, int(v))
    for ln in lines:
        print(ln)
    if xflag:
        print()
        print('--- 本段引用到的 RAM 地址反向交叉引用 ---')
        seen = set()
        for ln in lines:
            if '->' in ln:
                w = ln.split('->')[1].strip()
                if w.startswith('0x') and w not in seen:
                    seen.add(w)
                    print('  %s 被引用 (字面量池出现处): %s'
                          % (w, ', '.join('%08X' % x for x in xref(int(w, 16))[:6])))


if __name__ == '__main__':
    main()
