#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""t_statewriters2.py (v2, 线性扫描) — 全镜像找所有写到 STATE(0x20008580, offset 0) 的 store

修复：Thumb-2 字面量池在函数 bx lr 之后，必须随函数一起处理。
方法：线性前向扫描，仅在 push 处重置寄存器态（函数边界），pool 自然归属当前函数。
"""
import struct
import re
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB, CS_MODE_MCLASS

FW = 'fw_F051_ver03.bin'
BASE = 0x08000000
STATE = 0x20008580
REGS = ('r0', 'r1', 'r2', 'r3', 'r4', 'r5', 'r6', 'r7', 'r8', 'r9', 'r10', 'r11', 'r12')


def main():
    fw = open(FW, 'rb').read()
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS)
    md.skipdata = True
    insns = {}
    for i in md.disasm(fw, BASE):
        insns[i.address] = i
    order = sorted(insns.keys())

    # 线性前向：regstate[reg] = STATE 表示"当前持有状态字节地址"
    regstate = {}
    # 记录每个函数起点（最近 push）
    cur_fn = None
    results = []  # (store_addr, off, src, size, kind, val, fn)

    def trace_src(store_addr, reg):
        # 从 store 向前（同函数，遇 push 止）追 reg 最后定值
        a = store_addr
        n = 0
        while a in insns and n < 400:
            i = insns[a]
            dst = i.op_str.split(',')[0].strip() if i.op_str else ''
            if i.mnemonic == 'push' and a != store_addr:
                break
            if dst == reg:
                if i.mnemonic in ('mov', 'movs') and ',' in i.op_str:
                    rhs = i.op_str.split(',', 1)[1].strip()
                    if rhs.startswith('#'):
                        return 'const', int(rhs[1:], 0)
                    if rhs.startswith('r'):
                        return 'alias', rhs.split(',')[0].strip()
                    return 'calc', None
                if i.mnemonic.startswith('ldr'):
                    rhs = i.op_str.split(',', 1)[1].strip()
                    if '[pc' in rhs:
                        imm = int(rhs.split('#')[1].split(']')[0], 0)
                        return 'mem', ((a + 4) & ~3) + imm
                    return 'mem', None
                if i.mnemonic in ('add', 'sub', 'adds', 'subs', 'mul', 'and', 'orr', 'lsl'):
                    return 'calc', None
            a -= 2
            n += 1
        return 'unknown', None

    for a in order:
        i = insns[a]
        mn = i.mnemonic
        ops = i.op_str
        if mn == 'push':
            regstate = {}
            cur_fn = a
        if mn.startswith('ldr') and '[pc' in ops:
            try:
                imm = int(ops.split('#')[1].split(']')[0], 0)
            except Exception:
                imm = -1
            la = ((a + 4) & ~3) + imm
            if BASE <= la < BASE + len(fw) - 3:
                val = struct.unpack('<I', fw[la - BASE:la - BASE + 4])[0]
                if val == STATE:
                    dst = ops.split(',')[0].strip()
                    if dst in REGS:
                        regstate[dst] = True
        if mn in ('mov', 'movs') and ops.count(',') >= 1:
            dst = ops.split(',')[0].strip()
            rhs = ops.split(',', 1)[1].strip()
            if dst in REGS and rhs in regstate and rhs in REGS:
                regstate[dst] = True
        if mn.startswith('str'):
            m = ops
            ob = m.split(',')[1].strip()
            rb = re.search(r'\[([rR][0-9]+)', ob)
            if rb and rb.group(1).lower() in regstate:
                inner = ob[ob.find('[') + 1:ob.rfind(']')]
                if '#' in inner:
                    off = int(inner.split('#')[1], 0)
                elif ',' in inner:
                    off = None  # 寄存器偏移（动态）
                else:
                    off = 0     # 纯 [rX]，即 offset 0
                src = m.split(',')[0].strip()
                size = 4 if mn == 'str' else (2 if mn == 'strh' else 1)
                kind, val = trace_src(a, src)
                results.append((a, off, src, size, kind, val, cur_fn))

    print('全镜像写到 STATE 的 store 共 %d 处' % len(results))
    off0 = [r for r in results if r[1] == 0]
    dyn = [r for r in results if r[1] is None]
    print('  offset==0: %d | 动态偏移: %d' % (len(off0), len(dyn)))
    fours = [r for r in off0 if r[4] == 'const' and r[5] == 4]
    sixes = [r for r in off0 if r[4] == 'const' and r[5] == 6]
    print('常量4写入: %s' % (['0x%08X(fn%s)' % (r[0], '0x%08X' % r[6]) for r in fours] or '无'))
    print('常量6写入: %s' % (['0x%08X' % r[0] for r in sixes] or '无'))

    print('\n=== offset0 写入者（按函数去重）===')
    seen = set()
    for (sa, off, src, size, kind, val, fn) in sorted(off0, key=lambda x: x[6]):
        if fn in seen:
            continue
        seen.add(fn)
        if kind == 'const':
            tag = '常量=%d' % val
        elif kind == 'mem':
            tag = '内存源@0x%08X' % (val or 0)
        elif kind == 'alias':
            tag = '别名->%s' % val
        else:
            tag = kind
        print('  fn@0x%08X 写点0x%08X (%s) src=%s 源=%s' % (fn, sa, 'strb' if size == 1 else ('strh' if size == 2 else 'str'), src, tag))

    print('\n=== 动态偏移写入者（前 40，可能运行时 off=0 写 6）===')
    for (sa, off, src, size, kind, val, fn) in sorted(dyn, key=lambda x: x[0])[:40]:
        if kind == 'const':
            tag = '常量=%d' % val
        elif kind == 'mem':
            tag = '内存源@0x%08X' % (val or 0)
        elif kind == 'alias':
            tag = '别名->%s' % val
        else:
            tag = kind
        print('  fn@0x%08X 写点0x%08X (strb 动态偏移) src=%s 源=%s' % (fn, sa, src, tag))


if __name__ == '__main__':
    main()
