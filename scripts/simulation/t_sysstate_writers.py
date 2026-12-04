#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""t_sysstate_writers.py — 追某个 RAM 变量的写入者（REA 风格数据流追溯）

给定地址（默认 0x20008580），做两件事：
  1) 在字面量池里找等于 target 的位置，找 ldr 读取者，再在其函数内追 str/strb/strh
  2) 额外做"基址+偏移"扫描：对任意 RAM 区字面量 L，若 L<=target 且 target-L<=0xFFF，
     找 str/strb 的基址==L 且偏移==target-L 的写入（覆盖 struct 成员写法）

用法: python t_sysstate_writers.py 20008580
"""
import struct
import sys
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB, CS_MODE_MCLASS

FW = 'fw_F051_ver03.bin'
BASE = 0x08000000


def load_fw():
    return open(FW, 'rb').read()


def literal_pool(fw, target):
    """返回所有值==target 的字面量池位置（4 字节对齐）"""
    out = set()
    for off in range(0, len(fw) - 4, 4):
        if struct.unpack('<I', fw[off:off + 4])[0] == target:
            out.add((BASE + off) & ~3)
    return out


def reg_of(op_str):
    """从 'r0, [pc, #0x4b4]' 取基址寄存器名 r0"""
    return op_str.split(',')[0].strip()


def parse_ldr_readers(fw, md, target):
    """返回 [(addr, reg, pool_loc)]：哪些 ldr [pc] 加载了 target"""
    pool = literal_pool(fw, target)
    readers = []
    for i in md.disasm(fw, BASE):
        if not (i.mnemonic.startswith('ldr') and '[pc' in i.op_str):
            continue
        try:
            imm = int(i.op_str.split('#')[1].split(']')[0], 0)
        except Exception:
            continue
        la = ((i.address + 4) & ~3) + imm
        if la in pool:
            readers.append((i.address, reg_of(i.op_str), la))
    return pool, readers


def find_stores_in_func(fw, md, reader_addr, base_reg, target):
    """从 reader_addr 向后追，直到 bx lr / pop{pc}，收集以 base_reg(含别名) 为基址的 str*"""
    # 别名：base_reg 及后续 mov rZ, base_reg
    aliases = set([base_reg])
    stores = []
    started = False
    for i in md.disasm(fw[reader_addr - BASE:], reader_addr):
        if not started:
            if i.address == reader_addr:
                started = True
            else:
                continue
        # 别名传播
        if i.mnemonic in ('mov', 'movs') and i.op_str.endswith(',' + base_reg):
            dst = i.op_str.split(',')[0].strip()
            aliases.add(dst)
        # 函数结束
        if i.mnemonic == 'bx' and 'lr' in i.op_str:
            break
        if i.mnemonic == 'pop' and 'pc' in i.op_str:
            # 通常 pop{pc} 是返回，但 store 在其前已收集；再扫少量也无害
            pass
        # 直接 pc 相对 str（罕见）
        if i.mnemonic.startswith('str') and '[pc' in i.op_str:
            try:
                imm = int(i.op_str.split('#')[1].split(']')[0], 0)
            except Exception:
                imm = 0
            la = ((i.address + 4) & ~3) + imm
            if la == target:
                stores.append((i.address, i.mnemonic, i.op_str, 0, la))
            continue
        # 基址+偏移 str
        if i.mnemonic.startswith('str') and ('[' + base_reg) in i.op_str.replace(' ', ''):
            # 取偏移
            try:
                off = int(i.op_str.split('#')[1].split(']')[0], 0)
            except Exception:
                off = 0
            stores.append((i.address, i.mnemonic, i.op_str, off, target + off))
        # 别名基址
        for a in aliases:
            if a != base_reg and ('[' + a) in i.op_str.replace(' ', '') and i.mnemonic.startswith('str'):
                try:
                    off = int(i.op_str.split('#')[1].split(']')[0], 0)
                except Exception:
                    off = 0
                stores.append((i.address, i.mnemonic + '(alias ' + a + ')', i.op_str, off, target + off))
    # 去重
    seen = set()
    uniq = []
    for s in stores:
        if s[0] not in seen:
            seen.add(s[0])
            uniq.append(s)
    return uniq


def base_plus_offset_pass(fw, md, target):
    """扫描全固件：对任意 RAM 字面量 L（L<target, 差值<=0xFFF），
    找 str/strb/strh 基址==L 且偏移==target-L 的写入"""
    RAM_LO, RAM_HI = 0x20000000, 0x20009000
    # 收集所有 RAM 区字面量
    literals = {}
    for off in range(0, len(fw) - 4, 4):
        v = struct.unpack('<I', fw[off:off + 4])[0]
        if RAM_LO <= v <= RAM_HI:
            literals.setdefault((BASE + off) & ~3, v)
    hits = []
    for i in md.disasm(fw, BASE):
        if not i.mnemonic.startswith('str'):
            continue
        # 找基址寄存器（第一个操作数里的 [rX）
        import re
        m = re.search(r'\[([rR][0-9]+)', i.op_str)
        if not m:
            continue
        breg = m.group(1).lower()
        # 该基址必须来自某个字面量 L（在附近 ldr 加载），这里用全局扫描：找 ldr 加载 L 且 L+off==target
        # 简化：req 偏移
        try:
            off = int(i.op_str.split('#')[1].split(']')[0], 0)
        except Exception:
            off = 0
        # 反查：本函数内前述 ldr 加载的 L 是否 == target-off
        # 这里先收集 (i.address, breg, off)，稍后配对
        hits.append((i.address, i.mnemonic, i.op_str, breg, off))
    # 配对：对每个 store，向前找同函数里 ldr breg,=L 且 L+off==target
    results = []
    # 重新 disassemble 全固件建索引太重；改为：对每个 candidate store 地址，
    # 反向扫 300 条找 ldr breg
    for (sa, mn, os_, breg, off) in hits:
        need = target - off
        if not (RAM_LO <= need <= RAM_HI):
            continue
        # 反向窗口
        win = fw[max(0, sa - BASE - 1200): sa - BASE]
        md2 = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS)
        md2.skipdata = True
        found = False
        for j in md2.disasm(win, BASE + max(0, sa - BASE - 1200)):
            if j.address >= sa:
                break
            if j.mnemonic.startswith('ldr') and breg in j.op_str and '[pc' in j.op_str:
                try:
                    imm = int(j.op_str.split('#')[1].split(']')[0], 0)
                except Exception:
                    continue
                la = ((j.address + 4) & ~3) + imm
                if la == need:
                    found = True
                    results.append((sa, mn, os_, j.address, need))
        if not found:
            # 也允许 base 是 sp 之外的通用；保留但标记
            pass
    return results


def main():
    target = int(sys.argv[1], 16) if len(sys.argv) > 1 else 0x20008580
    fw = load_fw()
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS)
    md.skipdata = True

    print('=' * 70)
    print('追写入者: 0x%08X' % target)
    print('=' * 70)

    pool, readers = parse_ldr_readers(fw, md, target)
    print('\n[1] 精确字面量池位置: %d 处' % len(pool))
    for p in sorted(pool):
        print('     0x%08X' % p)
    print('[1] ldr 读取者: %d 条' % len(readers))
    for a, r, pl in readers:
        print('     0x%08X  ldr %s <- [0x%08X]' % (a, r, pl))

    print('\n[2] 各读取者函数内追 str/strb（含 mov 别名）:')
    any_store = False
    for a, r, pl in readers:
        st = find_stores_in_func(fw, md, a, r, target)
        if st:
            any_store = True
            print('   --- 读取者 0x%08X (base %s) ---' % (a, r))
            for sa, mn, os_, off, la in st:
                print('     0x%08X  %-22s %-30s off=%d -> 0x%08X' % (sa, mn, os_, off, la))
    if not any_store:
        print('     （精确字面量路径未直接发现 str；可能经基址+偏移写入，见 [3]）')

    print('\n[3] 基址+偏移扫描（覆盖 struct 成员写法）:')
    res = base_plus_offset_pass(fw, md, target)
    if res:
        for sa, mn, os_, la_addr, L in res:
            print('     store 0x%08X %-10s %-28s  <- 基址 0x%08X (ldr@0x%08X)' % (sa, mn, os_, L, la_addr))
    else:
        print('     （未发现基址+偏移写入）')

    print('\nRESULT exact_stores=%d  offset_stores=%d' % (
        sum(1 for a, r, pl in readers for _ in find_stores_in_func(fw, md, a, r, target)),
        len(res)))


if __name__ == '__main__':
    main()
