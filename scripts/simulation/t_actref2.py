#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""t_actref2.py — 字节级搜索激活函数指针 0x0802BDE2/0x0802BDE3（含非对齐），
以及查 0x0802DFF4(被激活函数调用) 的调用者，定位激活触发链。"""
import struct
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB, CS_MODE_MCLASS

FW = 'fw_F051_ver03.bin'
BASE = 0x08000000
ACT = 0x0802BDE2
CALLED = 0x0802DFF4


def main():
    fw = open(FW, 'rb').read()
    for name, val in (('0x0802BDE2', ACT), ('0x0802BDE3', ACT | 1)):
        b = struct.pack('<I', val)
        hits = []
        i = fw.find(b)
        while i != -1:
            hits.append(BASE + i)
            i = fw.find(b, i + 1)
        print('%s 字节级命中 %d 处:' % (name, len(hits)))
        for h in hits:
            print('  0x%08X' % h)
        if not hits:
            print('  (无)')

    # 查 0x0802DFF4 的调用者（被激活函数内部调用，可能是更可达的入口）
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS)
    md.skipdata = True
    callers = []
    for i in md.disasm(fw, BASE):
        if i.mnemonic in ('bl', 'blx') :
            # 解析目标
            t = i.op_str
            try:
                if t.startswith('#'):
                    tg = int(t[1:], 0)
                else:
                    continue
            except Exception:
                continue
            if tg == CALLED:
                callers.append(i.address)
    print('\n直接 bl/blx -> 0x0802DFF4 的调用点: %d 处' % len(callers))
    for c in callers[:20]:
        print('  0x%08X' % c)


if __name__ == '__main__':
    main()
