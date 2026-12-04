#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""fw_static_ref_probe.py — 静态取证探针（只读镜像，不修改任何老脚本）

命令:
  ref  <addr_hex> [window]  列出所有「有效地址」落在 target±window 内的 ldr/str，
                            带寄存器溯源（literal pool / mov #imm / base+offset）
  imm  <value_hex>          列出所有含该立即数的指令 + 值等于它的 literal pool
  dis  <start_hex> [count]  反汇编，literal pool 自动解析
  fn   <addr_hex>           从最近的 push 起打印整个函数
  call <addr_hex>           bl/blx/b 调用者 + 字面量池函数指针

关键：t_writers.py 只在字面量池里找「精确等于目标地址」的值，
     因此会漏掉 base(0x20001D38)+offset(0xA8) 这类写点。本脚本补上。
"""
import re
import struct
import sys
from capstone import (Cs, CS_ARCH_ARM, CS_MODE_THUMB, CS_MODE_MCLASS,
                      CS_OP_IMM, CS_OP_MEM, CS_OP_REG)

FW = 'fw_F051_ver03.bin'
BASE = 0x08000000
_fw = open(FW, 'rb').read()
_md = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS)
_md.detail = True
_md.skipdata = True
_INS = list(_md.disasm(_fw, BASE))
_BYADDR = {i.address: i for i in _INS}
_ORDER = [i.address for i in _INS]


def rd32(a):
    o = a - BASE
    if 0 <= o <= len(_fw) - 4:
        return struct.unpack('<I', _fw[o:o + 4])[0]
    return None


def pool_of(insn):
    """ldr rX,[pc,#imm] 的字面量地址与其值"""
    if not insn.mnemonic.startswith('ldr'):
        return None, None
    m = re.search(r'\[pc,\s*#([0-9a-fA-Fx]+)\]', insn.op_str)
    if not m:
        return None, None
    la = ((insn.address + 4) & ~3) + int(m.group(1), 0)
    return la, rd32(la)


def idx(addr):
    """二分找 addr 在 _ORDER 中的位置"""
    lo, hi = 0, len(_ORDER)
    while lo < hi:
        mid = (lo + hi) // 2
        if _ORDER[mid] < addr:
            lo = mid + 1
        else:
            hi = mid
    return lo


def insn_text(i):
    extra = ''
    la, v = pool_of(i)
    if la is not None and v is not None:
        extra = '   ; pool@%08X = 0x%08X' % (la, v)
    return '%08X  %-10s %-8s %-34s%s' % (i.address, i.bytes.hex(), i.mnemonic, i.op_str, extra)


def reg_name(op):
    if op.type == CS_OP_REG:
        return op.reg
    return None


def imm_of(insn):
    """返回指令里所有立即数 [(值, operand_index)]"""
    out = []
    for k, op in enumerate(insn.operands):
        if op.type == CS_OP_IMM:
            out.append((op.imm, k))
    return out


def find_def(reg, addr, back=96):
    """从 addr 向前回溯最多 back 条，找最近的定义 reg 的指令。
       返回 (值, 来源描述, 定义地址)。值 None 表示无法静态确定。"""
    p = idx(addr)
    start = max(0, p - back)
    delta = 0
    cur = reg
    for q in range(p - 1, start - 1, -1):
        i = _INS[q]
        mnemonic = i.mnemonic
        ops = i.op_str
        dst = ops.split(',')[0].strip() if ops else ''
        # push/pop 会恢复 callee-saved 寄存器；把它们当断链
        if mnemonic.startswith('push') and q != p - 1:
            return None, 'push边界', i.address
        if mnemonic.startswith('pop') and dst == cur:
            return None, 'pop恢复', i.address
        if mnemonic in ('bl', 'blx') and cur in ('r0', 'r1', 'r2', 'r3', 'r12', 'lr'):
            return None, 'bl破坏', i.address
        if dst != cur:
            continue
        la, v = pool_of(i)
        if mnemonic.startswith('ldr') and la is not None and v is not None:
            return ((v + delta) & 0xFFFFFFFF, 'pool@%08X(0x%08X)%s' % (la, v, _sgn(delta)), i.address)
        if mnemonic in ('mov', 'movs', 'movw') and len(i.operands) >= 2:
            src = i.operands[1]
            if src.type == CS_OP_IMM:
                return ((src.imm + delta) & 0xFFFFFFFF, 'mov #0x%X%s' % (src.imm, _sgn(delta)), i.address)
            if src.type == CS_OP_REG:
                cur = i.reg_name(src.reg)
                continue
        if mnemonic in ('adr', 'adr.w'):
            for val, k in imm_of(i):
                return ((val + delta) & 0xFFFFFFFF, 'adr 0x%X%s' % (val, _sgn(delta)), i.address)
        if mnemonic in ('add', 'adds', 'addw') and len(i.operands) >= 3:
            src = i.operands[1]
            last = i.operands[-1]
            if last.type == CS_OP_IMM and src.type == CS_OP_REG:
                delta += last.imm
                cur = i.reg_name(src.reg)
                continue
        if mnemonic in ('add', 'adds') and len(i.operands) == 2 and i.operands[1].type == CS_OP_IMM:
            delta += i.operands[1].imm
            continue
        if mnemonic in ('sub', 'subs') and len(i.operands) >= 3:
            src = i.operands[1]
            last = i.operands[-1]
            if last.type == CS_OP_IMM and src.type == CS_OP_REG:
                delta -= last.imm
                cur = i.reg_name(src.reg)
                continue
        if mnemonic == 'sub' and len(i.operands) == 2 and i.operands[1].type == CS_OP_IMM:
            delta -= i.operands[1].imm
            continue
        return None, '定义形式=%s %s' % (mnemonic, ops), i.address
    return None, '回溯超限', None


def _sgn(d):
    if d == 0:
        return ''
    return ' %+d' % d


def fn_start(addr, back=400):
    p = idx(addr)
    for q in range(p - 1, max(0, p - back), -1):
        if _INS[q].mnemonic.startswith('push'):
            return _INS[q].address
    return None


def do_ref(target, window=16):
    lo, hi = target - window, target + window
    hits = []
    for i in _INS:
        if not i.mnemonic.startswith(('ldr', 'str')):
            continue
        mem = None
        for op in i.operands:
            if op.type == CS_OP_MEM:
                mem = op.mem
                break
        if mem is None or mem.base == 0:
            continue
        basereg = i.reg_name(mem.base)
        val, how, defaddr = find_def(basereg, i.address)
        if val is None:
            continue
        eff = (val + mem.disp) & 0xFFFFFFFF
        if not (lo <= eff <= hi):
            continue
        hits.append((i, eff, how, defaddr))
    print('目标 0x%08X ±0x%X —— 有效地址命中 %d 条' % (target, window, len(hits)))
    print('%-9s %-9s %-8s %-40s %-38s %s' % ('访问地址', '有效地址', '类型', '指令', '溯源', '函数'))
    for i, eff, how, defaddr in hits:
        kind = 'RD' if i.mnemonic.startswith('ldr') else 'WR'
        fn = fn_start(i.address)
        fns = 'fn@%08X' % fn if fn else 'fn?'
        print('%08X  %08X  %-8s %-40s %-38s %s'
              % (i.address, eff, kind, '%s %s' % (i.mnemonic, i.op_str), how, fns))
        print('    | %s' % insn_text(i))
    print('RESULT refs=%d' % len(hits))


def do_imm(value):
    print('立即数 0x%X (= %d) 出现 positions:' % (value, value))
    n = 0
    for i in _INS:
        if i.mnemonic in ('mov', 'movs', 'movw', 'cmp', 'cmn', 'add', 'adds', 'sub', 'subs', 'addw', 'cmp.w'):
            for val, k in imm_of(i):
                if val == value:
                    print('  %s' % insn_text(i))
                    n += 1
                    break
    print('  指令命中 %d' % n)
    print('字面量池Word等于 0x%X:' % value)
    cnt = 0
    for off in range(0, len(_fw) - 3, 4):
        if struct.unpack('<I', _fw[off:off + 4])[0] == value:
            print('  %08X' % (BASE + off))
            cnt += 1
    print('  pool 命中 %d' % cnt)


def do_dis(start, count=40, stop=None):
    p = idx(start)
    sub = _INS[p:p + (count if stop is None else 100000)]
    for i in sub:
        if stop and i.address >= stop:
            break
        print(insn_text(i))
        if not stop and len(sub) > count:
            pass
        if not stop and i == sub[min(count - 1, len(sub) - 1)]:
            break


def do_fn(addr):
    s = fn_start(addr)
    if s is None:
        print('未找到 push 边界')
        return
    p = idx(s)
    for i in _INS[p:p + 400]:
        print(insn_text(i))
        if i.address > addr + 0x180 and i.mnemonic.startswith(('pop', 'bx')):
            break


def do_call(target):
    print('=== bl/blx/b → 0x%08X ===' % target)
    n = 0
    for i in _INS:
        if i.mnemonic in ('bl', 'blx', 'b.w', 'b', 'bx'):
            for val, k in imm_of(i):
                if (val & ~1) == (target & ~1):
                    print('  %s' % insn_text(i))
                    n += 1
    print('  直接调用 %d' % n)
    print('=== literal pool 中等于该地址 / 地址|1 ===')
    for off in range(0, len(_fw) - 3, 4):
        v = struct.unpack('<I', _fw[off:off + 4])[0]
        if v in ((target & ~1), (target & ~1) | 1):
            print('  %08X = %08X' % (BASE + off, v))


def main():
    if len(sys.argv) < 2:
        print(__doc__)
        return
    cmd = sys.argv[1]
    if cmd == 'ref':
        do_ref(int(sys.argv[2], 0), int(sys.argv[3], 0) if len(sys.argv) > 3 else 16)
    elif cmd == 'imm':
        do_imm(int(sys.argv[2], 0))
    elif cmd == 'dis':
        do_dis(int(sys.argv[2], 0), int(sys.argv[3], 0) if len(sys.argv) > 3 else 40)
    elif cmd == 'fn':
        do_fn(int(sys.argv[2], 0))
    elif cmd == 'call':
        do_call(int(sys.argv[2], 0))
    else:
        print(__doc__)


if __name__ == '__main__':
    main()
