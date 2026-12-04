#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""t_handlerscan.py — 枚举 messageType 处理器表 0x0804C668 / 内层命令表 0x0804C568，
对每个处理器函数扫描"是否写入系统状态字节 0x20008580（offset 0）"，并反向追源。

证据性质：静态（capstone 全量反汇编 + 单寄存器反向定值）。
输出按技能输出规范：每条结论带位置 + 认知状态。
"""
import struct
import re
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB, CS_MODE_MCLASS
from proto_sim import ProtoSim

FW = 'fw_F051_ver03.bin'
BASE = 0x08000000
STATE = 0x20008580
STATE_TBL = 0x0804C668
CMD_TBL = 0x0804C568
N_ENT = 0x20


def load():
    fw = open(FW, 'rb').read()
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS)
    md.skipdata = True
    insns = {}
    for i in md.disasm(fw, BASE):
        insns[i.address] = i
    return fw, insns


def fn_bounds(insns, addr):
    """向前找 push 起点，向后找 bx lr 终点（限 8KB）。"""
    a = addr
    fstart = addr
    while a in insns:
        if insns[a].mnemonic == 'push':
            fstart = a
            break
        a -= 2
        if addr - a > 6000:
            break
    a = addr
    fend = addr
    while a in insns:
        if insns[a].mnemonic == 'bx' and 'lr' in insns[a].op_str:
            fend = a
            break
        a += 2 if insns[a].size == 2 else 4
        if a - addr > 8000:
            break
    return fstart, fend


def find_base_aliases(insns, fstart, fend):
    """返回函数内持有 STATE(0x20008580) 的寄存器集合（含字面量加载与 add 构造与 mov 别名）。"""
    aliases = set()
    # 先收集字面量池里的 STATE
    for a in range(fstart, fend + 1, 1):
        if a in insns and insns[a].mnemonic.startswith('ldr') and '[pc' in insns[a].op_str:
            try:
                imm = int(insns[a].op_str.split('#')[1].split(']')[0], 0)
            except Exception:
                continue
            la = ((a + 4) & ~3) + imm
            if la == STATE:
                aliases.add(insns[a].op_str.split(',')[0].strip())
    # 一次正向扫描传播：mov rX,rY / add rX,rY,#k (若 rY 已知为 base 或 base-k) / 直接 add 出 STATE
    changed = True
    while changed:
        changed = False
        a = fstart
        while a <= fend and a in insns:
            i = insns[a]
            dst = i.op_str.split(',')[0].strip() if i.op_str else ''
            if i.mnemonic in ('mov', 'movs') and dst in ('r0', 'r1', 'r2', 'r3', 'r4', 'r5', 'r6', 'r7', 'r8', 'r9', 'r10', 'r11', 'r12'):
                rhs = i.op_str.split(',', 1)[1].strip() if ',' in i.op_str else ''
                if rhs in aliases and dst not in aliases:
                    aliases.add(dst); changed = True
            if i.mnemonic in ('add', 'adds') and dst in ('r0', 'r1', 'r2', 'r3', 'r4', 'r5', 'r6', 'r7', 'r8', 'r9', 'r10', 'r11', 'r12'):
                # add dst, rY, #imm
                m = re.match(r'(r\d+),\s*(r\d+),\s*#(0x[0-9a-fA-F]+|-?\d+)', i.op_str)
                if m:
                    ry, immv = m.group(2), int(m.group(3), 0)
                    if ry in aliases and dst not in aliases:
                        aliases.add(dst); changed = True
            a += 2 if i.size == 2 else 4
    return aliases


def trace_src(insns, store_addr, reg, limit=8):
    """从 store 处向前追 reg 的最后定值，返回 ('const',v) / ('mem',addr) / ('calc',None) / ('alias',reg) / ('unknown',None)。"""
    a = store_addr
    seen = 0
    while a in insns and seen < 200:
        i = insns[a]
        dst = i.op_str.split(',')[0].strip() if i.op_str else ''
        if dst == reg:
            if i.mnemonic in ('mov', 'movs') and ',' in i.op_str:
                rhs = i.op_str.split(',', 1)[1].strip()
                if rhs.startswith('#'):
                    return ('const', int(rhs[1:], 0), a)
                if rhs.startswith('r'):
                    return ('alias', rhs.split(',')[0].strip(), a)
                return ('calc', None, a)
            if i.mnemonic.startswith('ldr'):
                rhs = i.op_str.split(',', 1)[1].strip()
                if '[pc' in rhs:
                    imm = int(rhs.split('#')[1].split(']')[0], 0)
                    la = ((a + 4) & ~3) + imm
                    return ('mem', la, a)
                return ('mem', None, a)
            if i.mnemonic in ('add', 'sub', 'adds', 'subs', 'mul'):
                return ('calc', None, a)
        a -= 2
        seen += 1
    return ('unknown', None, None)


def scan_handler(insns, handler):
    if not (BASE <= handler < BASE + 0x60000):
        return None
    fstart, fend = fn_bounds(insns, handler)
    aliases = find_base_aliases(insns, fstart, fend)
    hits = []
    a = fstart
    while a <= fend and a in insns:
        i = insns[a]
        if i.mnemonic.startswith('str'):
            m = i.op_str
            ob = m.split(',')[1].strip()
            rb = re.search(r'\[([rR][0-9]+)', ob)
            if rb and rb.group(1).lower() in aliases:
                # 偏移
                try:
                    off = int(ob.split('#')[1].split(']')[0], 0)
                except Exception:
                    off = None  # 寄存器偏移
                src = m.split(',')[0].strip()
                size = 4 if i.mnemonic == 'str' else (2 if i.mnemonic == 'strh' else 1)
                kind, val, da = trace_src(insns, a, src)
                hits.append((a, off, src, size, kind, val, da))
        a += 2 if i.size == 2 else 4
    return hits


def main():
    fw, insns = load()
    ps = ProtoSim(verbose=False)
    ps.boot()
    print('boot ok\n')

    for name, tbl in (('messageType表 0x0804C668', STATE_TBL), ('内层命令表 0x0804C568', CMD_TBL)):
        print('==== %s ====' % name)
        for idx in range(N_ENT):
            h = ps.rd(tbl + idx * 4, 4)
            if not (BASE <= h < BASE + 0x60000):
                continue
            hits = scan_handler(insns, h)
            if not hits:
                continue
            off0 = [x for x in hits if x[1] == 0]
            if not off0:
                continue
            print('  idx=0x%02X  handler=0x%08X  含 offset0 写入 %d 处:' % (idx, h, len(off0)))
            for (sa, off, src, size, kind, val, da) in off0:
                if kind == 'const':
                    tag = '  <<< 常量=%d' % val
                elif kind == 'mem':
                    tag = '  (来自内存 0x%08X)' % (val if val else 0)
                elif kind == 'calc':
                    tag = '  (计算值)'
                elif kind == 'alias':
                    tag = '  (别名->%s)' % val
                else:
                    tag = '  (未知源)'
                print('      0x%08X  %s %s,[%s,#0]  src=%s %s' % (sa, 'strb' if size == 1 else 'str', src, src, src, tag))


if __name__ == '__main__':
    main()
