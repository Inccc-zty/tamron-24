#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""fw_timeconst_probe.py — 枚举 1~4 秒级时间常数（tick 1000..4000）及其指令上下文

用法: python fw_timeconst_probe.py [lo] [hi]   默认 1000 4000
"""
import struct
import sys
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB, CS_MODE_MCLASS, CS_OP_IMM

FW = 'fw_F051_ver03.bin'
BASE = 0x08000000
lo = int(sys.argv[1], 0) if len(sys.argv) > 1 else 1000
hi = int(sys.argv[2], 0) if len(sys.argv) > 2 else 4000
fw = open(FW, 'rb').read()
md = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS)
md.detail = True
md.skipdata = True
ins = list(md.disasm(fw, BASE))

print('=== 立即数 in [%d, %d] (0x%X..0x%X) ===' % (lo, hi, lo, hi))
buckets = {}
for i in ins:
    if i.mnemonic not in ('mov', 'movs', 'movw', 'cmp', 'cmn', 'add', 'adds',
                          'sub', 'subs', 'addw', 'mov.w', 'cmp.w'):
        continue
    for op in i.operands:
        if op.type == CS_OP_IMM and lo <= op.imm <= hi:
            buckets.setdefault(op.imm, []).append(i)
            break
for v in sorted(buckets):
    print('--- %d (0x%X) : %d 处 ---' % (v, v, len(buckets[v])))
    for i in buckets[v]:
        extra = ''
        if '[pc,' in i.op_str:
            try:
                la = ((i.address + 4) & ~3) + int(i.op_str.split('#')[1].split(']')[0], 0)
                extra = ' ; pool@%08X=0x%08X' % (la, struct.unpack('<I', fw[la-BASE:la-BASE+4])[0])
            except Exception:
                pass
        print('  %08X  %-10s %s%s' % (i.address, i.mnemonic, i.op_str, extra))

print()
print('=== literal pool Word in [%d, %d] ===' % (lo, hi))
cnt = 0
for off in range(0, len(fw) - 3, 4):
    v = struct.unpack('<I', fw[off:off + 4])[0]
    if lo <= v <= hi:
        print('  %08X = %d (0x%X)' % (BASE + off, v, v))
        cnt += 1
print('  pool 共 %d 处' % cnt)
