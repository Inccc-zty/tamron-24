#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""t_actidx.py — 找激活函数指针表(0x0804E9D2 周边)的索引者：谁读这张表并按索引取激活函数。

证据性质：静态（capstone 全量 + 字面量池读者 + 索引读取模式）。
"""
import struct
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB, CS_MODE_MCLASS

FW = 'fw_F051_ver03.bin'
BASE = 0x08000000
POINTERS = [0x0804E9D0, 0x0804E9D2, 0x0804E9D4, 0x0804E9D8, 0x0804E9DC, 0x0804E9E0, 0x0804E9E4]
ACT = 0x0802BE7C


def main():
    fw = open(FW, 'rb').read()
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS)
    md.skipdata = True
    insns = {}
    for i in md.disasm(fw, BASE):
        insns[i.address] = i

    # 找字面量池读者：ldr rX,[pc,#imm] -> 上述某个表地址
    readers = []
    for a, i in insns.items():
        if i.mnemonic.startswith('ldr') and '[pc' in i.op_str:
            try:
                imm = int(i.op_str.split('#')[1].split(']')[0], 0)
            except Exception:
                continue
            la = ((a + 4) & ~3) + imm
            if la in POINTERS:
                readers.append((a, i.op_str.split(',')[0].strip(), la))
    print('读表地址的字面量加载指令:')
    for (a, reg, la) in readers:
        print('  0x%08X  ldr %s,[pc] -> 0x%08X' % (a, reg, la))

    # 对每个读者，找函数内索引读取 [reg, rY, lsl #2] / [reg, rY, lsl #1]
    for (a, reg, la) in readers:
        # 函数起点
        fstart = a
        while fstart in insns and insns[fstart].mnemonic != 'push':
            fstart -= 2
            if a - fstart > 4000:
                break
        print('\n-- 读者 0x%08X (reg=%s) 所在函数 0x%08X --' % (a, reg, fstart))
        # 向后找 push 起点（正确）
        fa = fstart
        # 向前找 push
        ps = a
        while ps in insns and insns[ps].mnemonic != 'push':
            ps -= 2
            if a - ps > 6000:
                break
        # 扫描 ps..ps+0x400 找索引读取
        cur = ps
        while cur in insns and cur - ps < 0x400:
            i = insns[cur]
            if i.mnemonic.startswith('ldr') and reg in i.op_str and ('lsl' in i.op_str or 'lsl' in i.op_str):
                print('    0x%08X: %s %s  (索引读取 table[idx])' % (cur, i.mnemonic, i.op_str))
            if reg in i.op_str and 'lsl' in i.op_str and i.mnemonic.startswith('ldr'):
                pass
            cur += 2 if insns[cur].size == 2 else 4

    # 额外：直接搜全镜像里 "ldr ... [..., lsl #2]" 且基址来自上述表基的索引者已涵盖。
    # 输出所有命中读者的函数，便于下一步查调用者。
    print('\n=== 读者函数入口（下一步查其调用者 = 触发链）===')
    seen = set()
    for (a, reg, la) in readers:
        ps = a
        while ps in insns and insns[ps].mnemonic != 'push':
            ps -= 2
            if a - ps > 6000:
                break
        if ps not in seen:
            seen.add(ps)
            print('  0x%08X' % ps)


if __name__ == '__main__':
    main()
