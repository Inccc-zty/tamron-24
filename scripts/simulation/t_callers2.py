#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""t_callers2.py — 找一个函数的全部 bl 调用者，并打印上下文

用法: python t_callers2.py <addr_hex> [上下文指令数]
"""
import re
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB, CS_MODE_MCLASS

FW = 'fw_F051_ver03.bin'
BASE = 0x08000000


def main():
    target = int(sys.argv[1], 0)
    ctx = int(sys.argv[2]) if len(sys.argv) > 2 else 10
    fw = open(FW, 'rb').read()
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS)
    md.skipdata = True

    insns = list(md.disasm(fw, BASE))
    idx = {i.address: n for n, i in enumerate(insns)}

    hits = []
    for n, i in enumerate(insns):
        if i.mnemonic not in ('bl', 'blx'):
            continue
        m = re.match(r'#(0x[0-9a-fA-F]+)', i.op_str)
        if not m:
            continue
        if int(m.group(1), 16) == target:
            hits.append(n)

    print('调用 0x%08X 的 bl 点: %d 处' % (target, len(hits)))
    for n in hits:
        print('\n--- 调用点 0x%08X ---' % insns[n].address)
        for k in range(max(0, n - ctx), min(len(insns), n + 6)):
            i = insns[k]
            mk = ' <<<' if k == n else ''
            print('    %08X  %-10s %-30s%s'
                  % (i.address, i.bytes.hex(), i.mnemonic + ' ' + i.op_str, mk))


if __name__ == '__main__':
    main()
