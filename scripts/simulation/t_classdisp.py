#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""t_classdisp.py — dump 类派发表 0x20001C4C 及其 vtable，并找指定函数的调用者

用法:
  python t_classdisp.py                # 只 dump 类表 + vtable
  python t_classdisp.py 0x08033776     # 额外找该函数的 bl 调用者
"""
import re
import struct
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB, CS_MODE_MCLASS

FW = 'fw_F051_ver03.bin'
BASE = 0x08000000
CLS_TBL = 0x20001C4C      # 类派发表：7 个类对象的指针
NCLS = 8


def find_callers(target):
    """找所有 bl/blx 到 target 的调用点"""
    fw = open(FW, 'rb').read()
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS)
    md.skipdata = True
    out = []
    for i in md.disasm(fw, BASE):
        if i.mnemonic not in ('bl', 'blx'):
            continue
        m = re.match(r'#(0x[0-9a-fA-F]+)', i.op_str)
        if not m:
            continue
        if int(m.group(1), 16) == target:
            out.append(i.address)
    return out


def main():
    from proto_sim import ProtoSim
    ps = ProtoSim(FW)
    assert ps.boot(), 'boot 失败'
    rd = ps.rd

    print('=' * 74)
    print('类派发表 0x%08X（boot 后 RAM）' % CLS_TBL)
    print('=' * 74)
    for c in range(NCLS):
        objp = rd(CLS_TBL + c * 4)
        print('\n类 %d → 对象 0x%08X' % (c, objp))
        if not (0x20000000 <= objp < 0x20010000):
            print('    (非 RAM 对象，跳过)')
            continue
        row = []
        for off in range(0, 0x40, 4):
            v = rd(objp + off)
            row.append('+0x%02X=0x%08X' % (off, v))
        for k in range(0, len(row), 4):
            print('    ' + '  '.join(row[k:k + 4]))

    print('\n' + '=' * 74)
    print('★ 类对象指针在 RAM 里的存放位置（找 vtable 根）')
    print('=' * 74)
    for c in range(NCLS):
        objp = rd(CLS_TBL + c * 4)
        # vtable 在 0x20001BDC 附近？
        for cand in range(0x20001B00, 0x20001C60, 4):
            if rd(cand) == objp and objp:
                print('  类 %d 的对象指针 0x%08X 出现在 RAM 0x%08X (vtable[%d])'
                      % (c, objp, cand, (cand - 0x20001BDC) // 4))
                break

    if len(sys.argv) > 1:
        tgt = int(sys.argv[1], 0)
        print('\n' + '=' * 74)
        print('调用者 of 0x%08X' % tgt)
        print('=' * 74)
        cs = find_callers(tgt)
        print('  bl 调用点 %d 处: %s' % (len(cs), ', '.join('0x%08X' % c for c in cs)))
        if cs:
            md = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS)
            fw = open(FW, 'rb').read()
            for c in cs:
                st = c - 24
                print('\n  --- 调用点 0x%08X 上文 ---' % c)
                for i in md.disasm(fw[st - BASE:st - BASE + 40], st):
                    mark = ' <<<' if i.address == c else ''
                    print('    %08X  %-10s %-24s%s' % (i.address, i.bytes.hex(),
                                                      i.mnemonic + ' ' + i.op_str, mark))


if __name__ == '__main__':
    main()
