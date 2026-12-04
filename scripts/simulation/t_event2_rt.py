#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""t_event2_rt.py — 运行时读事件表，定位 event 2 处理器并判定状态门

依赖 proto_sim（完整 boot）。
"""
import struct
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB, CS_MODE_MCLASS
from proto_sim import ProtoSim

FW = 'fw_F051_ver03.bin'
BASE = 0x08000000
EVT_TBL = 0x20001C4C
EVT_ID = 2


def main():
    ps = ProtoSim(verbose=False)
    ok = ps.boot()
    print('boot ok =', ok)
    if not ok:
        return

    # 1) 读数组基址
    arr = ps.rd(EVT_TBL, 4)
    print('事件表数组基址 @0x%08X = 0x%08X' % (EVT_TBL, arr))

    # 2) event 2 槽 = arr + 8
    slot2 = arr + EVT_ID * 4
    struct_ptr = ps.rd(slot2, 4)
    print('event%d 槽 @0x%08X -> struct 指针 = 0x%08X' % (EVT_ID, slot2, struct_ptr))

    # 3) handler = struct + 0x28
    handler = ps.rd(struct_ptr + 0x28, 4)
    print('handler(+0x28) = 0x%08X' % handler)

    # 4) 反汇编 handler，找 [0x20008580] cmp #6
    fw = open(FW, 'rb').read()
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS)
    md.skipdata = True
    if not (BASE <= handler < BASE + len(fw)):
        print('handler 不在 ROM，无法静态反汇编')
        return
    print('\n--- 反汇编 handler 0x%08X（前 120 条，找状态门）---' % handler)
    gate_hit = False
    for i in md.disasm(fw[handler - BASE: handler - BASE + 2400], handler):
        if i.mnemonic == 'bx' and 'lr' in i.op_str:
            break
        # 标出读取 0x20008580 的指令
        mark = ''
        if i.mnemonic.startswith('ldr') and '[pc' in i.op_str:
            try:
                imm = int(i.op_str.split('#')[1].split(']')[0], 0)
            except Exception:
                imm = 0
            la = ((i.address + 4) & ~3) + imm
            if la == 0x20008580:
                mark = '   <<< 读系统状态'
                gate_hit = True
        print('  %08X  %-10s %-32s%s' % (i.address, i.mnemonic, i.op_str, mark))
    print('\nRESULT handler=0x%08X  reads_sysstate=%s' % (handler, gate_hit))


if __name__ == '__main__':
    main()
