#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""t_writers.py — 通用「谁写了某个 RAM 字节」线性扫描器

用法: python t_writers.py <addr_hex> [addr_hex2 ...]
例:   python t_writers.py 0x20008577 0x20007E74

方法（承自 t_statewriters2.py，已验证）：
  - 全镜像线性前向反汇编，push 处重置寄存器态（=函数边界）
  - 跟踪「某寄存器当前持有目标地址」（经 ldr.w [pc,#imm] 从字面量池取）
  - 命中 str/strb/strh 且基址寄存器持有目标地址 → 记录写点
  - 再向前回溯源寄存器的定值 → 常量 / 内存 / 别名 / 计算

【重要】字面量池里存的是「值」，比较时必须读 fw[la] 的值，不是 la 本身。
"""
import struct
import re
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB, CS_MODE_MCLASS

FW = 'fw_F051_ver03.bin'
BASE = 0x08000000
REGS = ('r0', 'r1', 'r2', 'r3', 'r4', 'r5', 'r6', 'r7', 'r8', 'r9', 'r10',
        'r11', 'r12')


def scan(target):
    fw = open(FW, 'rb').read()
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS)
    md.skipdata = True
    insns = {}
    for i in md.disasm(fw, BASE):
        insns[i.address] = i
    order = sorted(insns.keys())

    def trace_src(store_addr, reg):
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
                if i.mnemonic in ('add', 'sub', 'adds', 'subs', 'mul', 'and',
                                  'orr', 'lsl', 'lsr', 'lsls', 'lsrs'):
                    return 'calc', None
            a -= 2
            n += 1
        return 'unknown', None

    regstate = {}
    cur_fn = None
    results = []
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
                if val == target:
                    dst = ops.split(',')[0].strip()
                    if dst in REGS:
                        regstate[dst] = True
        if mn in ('mov', 'movs') and ops.count(',') >= 1:
            dst = ops.split(',')[0].strip()
            rhs = ops.split(',', 1)[1].strip()
            if dst in REGS and rhs in regstate and rhs in REGS:
                regstate[dst] = True
        if mn.startswith('str'):
            ob = ops.split(',')[1].strip()
            rb = re.search(r'\[([rR][0-9]+)', ob)
            if rb and rb.group(1).lower() in regstate:
                inner = ob[ob.find('[') + 1:ob.rfind(']')]
                if '#' in inner:
                    off = int(inner.split('#')[1], 0)
                elif ',' in inner:
                    off = None
                else:
                    off = 0
                src = ops.split(',')[0].strip()
                size = 4 if mn == 'str' else (2 if mn == 'strh' else 1)
                kind, val = trace_src(a, src)
                results.append((a, off, src, size, kind, val, cur_fn))
    return results


def main():
    targets = [int(a, 0) for a in sys.argv[1:]] or [0x20008577]
    for target in targets:
        res = scan(target)
        print('=' * 74)
        print('目标 0x%08X —— 命中 store 共 %d 处' % (target, len(res)))
        off0 = [r for r in res if r[1] == 0]
        dyn = [r for r in res if r[1] is None]
        nz = [r for r in res if r[1] not in (0, None)]
        print('  offset==0: %d | 动态偏移: %d | 非零固定偏移: %d'
              % (len(off0), len(dyn), len(nz)))
        print('  --- offset==0 写者（按函数去重）---')
        seen = set()
        for (sa, off, src, size, kind, val, fn) in sorted(off0, key=lambda x: x[6] or 0):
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
            print('    fn@0x%08X 写点0x%08X (%s) src=%s 源=%s'
                  % (fn, sa, {4: 'str', 2: 'strh', 1: 'strb'}[size], src, tag))
        if dyn:
            print('  --- 动态偏移写者（前 30）---')
            for (sa, off, src, size, kind, val, fn) in sorted(dyn)[:30]:
                if kind == 'const':
                    tag = '常量=%d' % val
                elif kind == 'mem':
                    tag = '内存源@0x%08X' % (val or 0)
                else:
                    tag = kind
                print('    fn@0x%08X 写点0x%08X (%s dyn) src=%s 源=%s'
                      % (fn, sa, {4: 'str', 2: 'strh', 1: 'strb'}[size], src, tag))
        print()


if __name__ == '__main__':
    main()
