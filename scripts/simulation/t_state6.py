#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""t_state6.py — 反向数据流：谁把常量 6 写进系统状态字节 0x20008580

方法（REA 风格，单寄存器后向定值）：
  1) 复用 t_sysstate_writers 的逻辑，收集所有写到 offset 0（=0x20008580）的 store
  2) 对每个 store，解析被写寄存器 S（str 的第一操作数）
  3) 从 store 地址向前（同函数内，遇 push 止）找 S 的最后一次定值：
       movs/mov S, #imm  -> 常量
       movs/mov S, rY    -> 追一层别名
       ldr  S, [..]      -> 来自内存（标注来源地址，若来自字面量池则标 mem@pool）
       add/sub S, ...    -> 计算值
  4) 输出所有"写入常量"的 store，重点看 ==6 / ==4 / ==5
"""
import struct
import sys
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB, CS_MODE_MCLASS

FW = 'fw_F051_ver03.bin'
BASE = 0x08000000
TARGET = 0x20008580


def main():
    fw = open(FW, 'rb').read()
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS)
    md.skipdata = True
    # 全量反汇编，建地址->指令 索引（仅索引一次）
    insns = {}
    for i in md.disasm(fw, BASE):
        insns[i.address] = i

    # 1) 收集写到 TARGET(offset0) 的 store：base 寄存器来自精确字面量池读者
    # 先找字面量池位置
    pool = set()
    for off in range(0, len(fw) - 4, 4):
        if struct.unpack('<I', fw[off:off + 4])[0] == TARGET:
            pool.add((BASE + off) & ~3)
    # 找 ldr 读者
    readers = []  # (addr, basereg, poolloc)
    for a, i in insns.items():
        if i.mnemonic.startswith('ldr') and '[pc' in i.op_str:
            try:
                imm = int(i.op_str.split('#')[1].split(']')[0], 0)
            except Exception:
                continue
            la = ((a + 4) & ~3) + imm
            if la in pool:
                readers.append((a, i.op_str.split(',')[0].strip(), la))

    # 对每个读者所在函数，找 store 到 [base, #0]
    stores = []  # (store_addr, src_reg, base_reg)
    for ra, base, pl in readers:
        # 函数向后窗口：直到 bx lr
        addr = ra
        aliases = set([base])
        while addr in insns:
            i = insns[addr]
            if i.mnemonic == 'bx' and 'lr' in i.op_str:
                break
            if i.mnemonic in ('mov', 'movs') and i.op_str.endswith(',' + base):
                aliases.add(i.op_str.split(',')[0].strip())
            # store 到 [base,#0] 或 [alias,#0]
            if i.mnemonic.startswith('str') and '[pc' not in i.op_str:
                # 解析 base
                m = i.op_str  # 形如 r1, [r0] 或 r1, [r0, #0x1c]
                ob = m.split(',')[1].strip()
                # 取 [ 后到 ] 前的寄存器
                import re
                rb = re.search(r'\[([rR][0-9]+)', ob)
                if rb and rb.group(1).lower() in aliases:
                    # 取偏移
                    try:
                        off = int(ob.split('#')[1].split(']')[0], 0)
                    except Exception:
                        off = 0
                    if off == 0:
                        src = m.split(',')[0].strip()
                        stores.append((addr, src, rb.group(1).lower()))
            addr += 2 if i.size == 2 else 4
            if addr - ra > 4000:
                break

    print('写到 0x20008580(offset0) 的 store 共 %d 处' % len(stores))

    # 2) 对每个 store 反向追 src 寄存器定值
    def back_def(store_addr, reg, depth=0):
        """返回 (kind, value, def_addr)。kind in {const, mem, alias, calc, unknown}"""
        if depth > 3:
            return ('unknown', None, None)
        addr = store_addr
        # 向前找函数起点（push）
        # 先把函数起点定为向前遇到的第一个 push
        fstart = store_addr
        a = store_addr
        while a in insns:
            ii = insns[a]
            if ii.mnemonic == 'push':
                fstart = a
                break
            a -= 2 if False else 2
            if a < BASE or a < store_addr - 4000:
                break
        # 从 store 向前到 fstart
        a = store_addr
        last = None
        while a >= fstart:
            if a not in insns:
                a -= 2
                continue
            i = insns[a]
            # 是否定义 reg
            dst = None
            if i.mnemonic in ('mov', 'movs', 'mov.w') and i.op_str.split(',')[0].strip() == reg:
                dst = reg
                rhs = i.op_str.split(',', 1)[1].strip()
                if rhs.startswith('#'):
                    return ('const', int(rhs[1:], 0), a)
                # mov reg, rY
                if rhs.startswith('r') or rhs.startswith('R'):
                    ry = rhs.split(',')[0].strip() if ',' in rhs else rhs
                    ry = ry.lower()
                    r2 = back_def(a, ry, depth + 1)
                    return ('alias', r2, a)
                return ('calc', None, a)
            if i.mnemonic.startswith('ldr') and i.op_str.split(',')[0].strip() == reg:
                # 来自内存
                rhs = i.op_str.split(',', 1)[1].strip()
                if '[pc' in rhs:
                    try:
                        imm = int(rhs.split('#')[1].split(']')[0], 0)
                    except Exception:
                        imm = 0
                    la = ((a + 4) & ~3) + imm
                    return ('mem', la, a)
                return ('mem', None, a)
            if i.mnemonic in ('add', 'sub', 'adds', 'subs') and i.op_str.split(',')[0].strip() == reg:
                return ('calc', None, a)
            a -= 2
        return ('unknown', None, None)

    print('\n=== 写入常量值的 store（重点 ==6）===')
    const_hits = []
    for (sa, src, base) in stores:
        kind, val, da = back_def(sa, src)
        if kind == 'const':
            const_hits.append((sa, src, val, da))
            tag = '  <<< 6!' if val == 6 else ('  (run?)' if val == 4 else '')
            print('  0x%08X  str %s,[%s]  源=%s 常量=%d  @0x%08X%s' % (sa, src, base, src, val, da, tag))
    print('\n常量写入统计: %d 处' % len(const_hits))
    sixes = [c for c in const_hits if c[2] == 6]
    print('其中写入 6 的: %d 处 ->' % len(sixes), ['0x%08X' % c[0] for c in sixes])
    fours = [c for c in const_hits if c[2] == 4]
    print('其中写入 4 的: %d 处 ->' % len(fours), ['0x%08X' % c[0] for c in fours])
    RESULT = 'six_writers=%d four_writers=%d const_total=%d' % (len(sixes), len(fours), len(const_hits))
    print('\nRESULT ' + RESULT)


if __name__ == '__main__':
    main()
