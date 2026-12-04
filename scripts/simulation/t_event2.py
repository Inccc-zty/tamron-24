#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""t_event2.py — 找事件号 2 的真实处理器，并判定它是否用 [0x20008580]==6 挡动作

事件分发器 0x0802E01A：
    r2 = [0x20001C4C]              ; 数组基址（每个元素 4 字节 = 指向一个 struct）
    r2 = [r2 + event_id*4]        ; struct 指针
    r2 = [r2 + 0x28]              ; handler 函数指针
    blx r2

步骤：
  1) 找 0x20001C4C 的 ldr 读取者，在其函数内追 str 到 [base, #8]（event 2 槽），
     得到写入的 struct 指针（追源寄存器到字面量池，取 ROM 地址）
  2) 在固件里读 struct_ptr + 0x28 的 4 字节 -> handler 地址
  3) 反汇编 handler，看是否 ldrb [0x20008580] ; cmp #6
"""
import struct
import re
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB, CS_MODE_MCLASS

FW = 'fw_F051_ver03.bin'
BASE = 0x08000000
EVT_TBL = 0x20001C4C
EVT_ID = 2
SLOT_OFF = EVT_ID * 4  # 0x08


def main():
    fw = open(FW, 'rb').read()
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS)
    md.skipdata = True
    insns = {}
    for i in md.disasm(fw, BASE):
        insns[i.address] = i

    # 1) 找 0x20001C4C 字面量池
    pool = set()
    for off in range(0, len(fw) - 4, 4):
        if struct.unpack('<I', fw[off:off + 4])[0] == EVT_TBL:
            pool.add((BASE + off) & ~3)
    readers = []
    for a, i in insns.items():
        if i.mnemonic.startswith('ldr') and '[pc' in i.op_str:
            try:
                imm = int(i.op_str.split('#')[1].split(']')[0], 0)
            except Exception:
                continue
            la = ((a + 4) & ~3) + imm
            if la in pool:
                readers.append((a, i.op_str.split(',')[0].strip()))

    print('事件表 0x%08X 读取者 %d 条' % (EVT_TBL, len(readers)))

    candidate_structs = set()
    for ra, base in readers:
        addr = ra
        aliases = set([base])
        while addr in insns:
            i = insns[addr]
            if i.mnemonic == 'bx' and 'lr' in i.op_str:
                break
            if i.mnemonic in ('mov', 'movs') and i.op_str.endswith(',' + base):
                aliases.add(i.op_str.split(',')[0].strip())
            if i.mnemonic.startswith('str') and '[pc' not in i.op_str:
                m = i.op_str
                ob = m.split(',')[1].strip()
                rb = re.search(r'\[([rR][0-9]+)', ob)
                if rb and rb.group(1).lower() in aliases:
                    try:
                        off = int(ob.split('#')[1].split(']')[0], 0)
                    except Exception:
                        off = None
                    if off is not None and off % 4 == 0 and off <= 0x1C:
                        src = m.split(',')[0].strip()
                        val = back_to_literal(insns, addr, src)
                        tag = '  <<< EVENT2' if off == SLOT_OFF else ''
                        print('  0x%08X  str %s,[%s,#0x%x]  源=%s  值=%s%s' %
                              (addr, src, base, off,
                               src, ('0x%08X' % val) if val is not None else '?', tag))
                        if off == SLOT_OFF and val is not None:
                            candidate_structs.add(val)
            addr += 2 if i.size == 2 else 4
            if addr - ra > 4000:
                break

    if not candidate_structs:
        print('未找到 event2 的 struct 指针写入（可能经基址+偏移或间接）')
        return

    # 2) 读 handler = struct + 0x28
    for sp in candidate_structs:
        if not (BASE <= sp < BASE + len(fw)) and not (0x20000000 <= sp < 0x20009000):
            # 可能是指向 RAM 的指针；尝试在固件里按 ROM 地址读
            pass
        # 若 sp 是 ROM 地址，直接从 fw 读 +0x28
        if BASE <= sp < BASE + len(fw):
            h = struct.unpack('<I', fw[sp - BASE + 0x28: sp - BASE + 0x2C])[0]
            print('\nstruct@0x%08X  ->  handler(+0x28) = 0x%08X' % (sp, h))
            check_gate(fw, md, h)
        else:
            print('\nstruct@0x%08X 不在 ROM 区间（RAM 指针），无法直接读' % sp)


def back_to_literal(insns, from_addr, reg):
    """从 from_addr 向前找 reg 的最后一次定值；若是 ldr [pc] 字面量则返回其值"""
    a = from_addr
    fstart = from_addr
    while a in insns:
        ii = insns[a]
        if ii.mnemonic == 'push':
            fstart = a
            break
        a -= 2
        if a < from_addr - 4000:
            break
    a = from_addr
    while a >= fstart:
        if a not in insns:
            a -= 2
            continue
        i = insns[a]
        d = i.op_str.split(',')[0].strip()
        if d == reg:
            if i.mnemonic.startswith('ldr') and '[pc' in i.op_str:
                try:
                    imm = int(i.op_str.split('#')[1].split(']')[0], 0)
                except Exception:
                    imm = 0
                la = ((a + 4) & ~3) + imm
                # la 是字面量池位置，读里面的值
                if BASE <= la < BASE + len(fw) - 3:
                    return struct.unpack('<I', fw[la - BASE: la - BASE + 4])[0]
                return None
            if i.mnemonic in ('mov', 'movs'):
                rhs = i.op_str.split(',', 1)[1].strip()
                if rhs.startswith('#'):
                    return int(rhs[1:], 0)
                if rhs.lower().startswith('r'):
                    return back_to_literal(insns, a, rhs.split(',')[0].strip().lower())
            return None
        a -= 2
    return None


def check_gate(fw, md, handler):
    """反汇编 handler，找是否 ldrb [..]==0x20008580 ; cmp #6"""
    if not (BASE <= handler < BASE + len(fw)):
        print('  handler 不在 ROM 区间，跳过反汇编')
        return
    # 扫描 handler 函数（到 bx lr），检查是否引用 0x20008580
    md2 = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS)
    md2.skipdata = True
    # 找 handler 的字面量池里有无 0x20008580
    hit = False
    for i in md2.disasm(fw[handler - BASE: handler - BASE + 2000], handler):
        if i.mnemonic == 'bx' and 'lr' in i.op_str:
            break
        if i.mnemonic.startswith('ldr') and '[pc' in i.op_str:
            try:
                imm = int(i.op_str.split('#')[1].split(']')[0], 0)
            except Exception:
                imm = 0
            la = ((i.address + 4) & ~3) + imm
            if la == 0x20008580:
                # 看后续是否 cmp #6
                hit = True
                print('  handler 0x%08X 引用 0x20008580 @0x%08X' % (handler, i.address))
    if hit:
        print('  >>> handler 内部确实读 [0x20008580]（很可能就是状态门）')
    else:
        print('  handler 0x%08X 未直接引用 0x20008580（门不在此）' % handler)


if __name__ == '__main__':
    main()
