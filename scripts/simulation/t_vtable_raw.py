#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""t_vtable_raw.py — dump 类 vtable 的原始字节，判断到底是「函数指针表」还是「描述符表」

背景：类1 vtable[+0x08] = 0x08033777（写 PHASE=6 的函数），
     但 +0x14 = 0x08033907 处的字节是 "0200 0020 7047"
     = movs r2,r0 / movs r0,#0 / bx lr  → 不像函数入口，像跳板或描述符。
     所以必须看原始字节 + 每个槽指向处的实际内容。

用法: python t_vtable_raw.py [类索引...]
"""
import struct

from proto_sim import ProtoSim

FW = 'fw_F051_ver03.bin'
BASE = 0x08000000
CLASS_TBL = 0x20001C4C


def main():
    import sys
    cls_list = [int(a) for a in sys.argv[1:]] or [1]
    ps = ProtoSim(FW)
    assert ps.boot(), 'boot 失败'
    rd, uc = ps.rd, ps.uc

    for c in cls_list:
        objp = rd(CLASS_TBL + c * 4)
        print('=' * 74)
        print('类 %d → vtable 基址 0x%08X' % (c, objp))
        print('=' * 74)
        for off in range(0, 0x40, 4):
            v = rd(objp + off)
            raw = bytes(uc.mem_read(objp + off, 4)).hex(' ')
            extra = ''
            if BASE <= v < BASE + 391168:
                code = bytes(uc.mem_read(v, 8)).hex(' ')
                extra = ' @0x%08X: %s' % (v, code)
            elif 0x20000000 <= v < 0x20010000:
                extra = ' (RAM 指针)'
            print('  +0x%02X  值=0x%08X  原始=[%s]%s' % (off, v, raw, extra))
        print()


if __name__ == '__main__':
    main()
