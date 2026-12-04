#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""t_vtdisp.py — 找「按索引调用 vtable 槽」的派发器

已知结构（2026-10-20 实证）：
  0x20001C4C = 类派发表（7 个类对象指针）
  每个类对象本身就是一个 vtable（+0x00..+0x2C 是函数指针）
  0x0802DFF4(cls, arg)  → blx vtable[cls][+0x24]
  0x0802E046(cls,a,b,c)  → blx vtable[cls][+0x2C]
  ★ 类1[+0x08] = 0x08033777  写 PHASE=6
  ★ 类2[+0x08] = 0x0802BE7D  写 STATE=6

本脚本：扫描所有 blx/bl 间接调用点，看其目标寄存器是否来自
        "类对象基址 + 索引*4" 的模式 → 找出真正的 vtable 派发器。
用法: python t_vtdisp.py
"""
import struct
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB, CS_MODE_MCLASS

FW = 'fw_F051_ver03.bin'
BASE = 0x08000000

# 关键 vtable 槽（boot 后实测）
CLASS_TBL = 0x20001C4C
VT = {
    1: 0x20001B70,
    2: 0x20001BDC,
    5: 0x20001D78,
}


def main():
    fw = open(FW, 'rb').read()
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS)
    md.skipdata = True
    insns = []
    for i in md.disasm(fw, BASE):
        insns.append(i)

    print('=' * 74)
    print('扫描「经类对象基址 + 索引*4」的间接调用（vtable 派发器）')
    print('=' * 74)

    # 找所有把类对象地址载入寄存器的指令（字面量池里就是类对象地址）
    # 目标：形如  ldr rX, [rY, rZ, lsl #2]  或  ldr rX, [rY, #imm]
    hits = []
    for i in insns:
        op = i.op_str
        if 'lsl #2' not in op:
            continue
        if not (i.mnemonic.startswith('ldr')):
            continue
        # 找基址寄存器
        dst = op.split(',')[0].strip()
        mem = op[op.find('[') + 1:op.rfind(']')]
        rb = mem.split(',')[0].strip()
        if not rb.startswith('r'):
            continue
        # 回溯基址寄存器的定义
        idx = insns.index(i)
        for j in range(max(0, idx - 40), idx):
            prev = insns[j]
            pdst = prev.op_str.split(',')[0].strip() if prev.op_str else ''
            if pdst != rb:
                continue
            if prev.mnemonic.startswith('ldr') and '[pc' in prev.op_str:
                try:
                    imm = int(prev.op_str.split('#')[1].split(']')[0], 0)
                except Exception:
                    continue
                la = ((prev.address + 4) & ~3) + imm
                if not (BASE <= la < BASE + len(fw) - 3):
                    continue
                val = struct.unpack('<I', fw[la - BASE:la - BASE + 4])[0]
                if val in VT.values():
                    hits.append((i.address, i.mnemonic, i.op_str, rb, val,
                                 CLASS_TBL))
                    break
                if val == CLASS_TBL:
                    hits.append((i.address, i.mnemonic, i.op_str, rb, val,
                                 CLASS_TBL))
                    break

    seen = set()
    for (a, mn, op, rb, val, tag) in hits:
        key = (a,)
        if key in seen:
            continue
        seen.add(key)
        kind = '类派发表' if val == CLASS_TBL else '类vtable基址'
        print('  %08X  %-10s %-30s 基址=%s(%s)' % (a, mn, op, rb, kind))
        # 打印上下文
        for j in range(max(0, insns.index(
                next(x for x in insns if x.address == a)) - 6),
                insns.index(next(x for x in insns if x.address == a)) + 4):
            k = insns[j]
            mk = ' <<<' if k.address == a else ''
            print('      %08X  %-10s %-24s%s'
                  % (k.address, k.bytes.hex(), k.mnemonic + ' ' + k.op_str, mk))
        print()


if __name__ == '__main__':
    main()
