#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""t_spinscan.py — 全固件扫描「软件忙等空转循环」并统计

【模式】
  ... ldr rX,[sp] ; cmp rX,#4 ; bhs EXIT ; bl 0x0802E5B0 ; ldr ; adds ; str ; b LOOP
  外层常见 10×1000×4。

【本脚本】
  1. 列出全部 99 处 `bl 0x0802E5B0` 调用点及其所在循环的三级上界
  2. 汇总「空转总次数」估算
  3. 输出每处循环的 (内层bhs地址, 中层bhs地址, 外层bhs地址)，
     便于批量打补丁

用法: python t_spinscan.py
"""
import re
import struct

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB, CS_MODE_MCLASS

FW = 'fw_F051_ver03.bin'
BASE = 0x08000000
NOPCALL = 0x0802E5B0


def main():
    fw = open(FW, 'rb').read()
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS)
    md.skipdata = True
    insns = list(md.disasm(fw, BASE))
    idx = {i.address: n for n, i in enumerate(insns)}

    calls = []
    for n, i in enumerate(insns):
        if i.mnemonic != 'bl':
            continue
        m = re.match(r'#(0x[0-9a-fA-F]+)', i.op_str)
        if m and int(m.group(1), 16) == NOPCALL:
            calls.append(n)

    print('=' * 78)
    print('空转调用点 %d 处' % len(calls))
    print('=' * 78)

    # 每个调用点往上找：内层 cmp+bhs，中层 cmp+bhs，外层 cmp+bhs
    loops = []
    for n in calls:
        inner_bhs = None
        mid_bhs = None
        out_bhs = None
        # 内层：往前找最近的 `cmp rX,#4` + bhs
        for j in range(n, max(-1, n - 12), -1):
            if insns[j].mnemonic == 'bhs':
                inner_bhs = insns[j]
                break
        if inner_bhs is None:
            continue
        # 中层：再往前
        for j in range(idx[inner_bhs.address], max(-1, idx[inner_bhs.address] - 20), -1):
            if insns[j].mnemonic == 'bhs':
                mid_bhs = insns[j]
                break
        # 外层
        if mid_bhs is not None:
            for j in range(idx[mid_bhs.address], max(-1, idx[mid_bhs.address] - 30), -1):
                if insns[j].mnemonic == 'bhs':
                    out_bhs = insns[j]
                    break
        loops.append((insns[n].address, inner_bhs, mid_bhs, out_bhs))

    # 统计各上界
    def bound_of(bhs):
        """找 bhs 前面那条 cmp 的立即数"""
        if bhs is None:
            return None
        j = idx[bhs.address]
        for k in range(j - 1, max(-1, j - 4), -1):
            ins = insns[k]
            if ins.mnemonic in ('cmp', 'cmp.w'):
                mm = re.search(r'#(0x[0-9a-fA-F]+)', ins.op_str)
                if mm:
                    return int(mm.group(1), 16)
        return None

    b_in = bound_of(loops[0][1]) if loops else None
    b_mid = bound_of(loops[0][2]) if loops else None
    b_out = bound_of(loops[0][3]) if loops else None
    print('典型结构上界: 内层=%s 中层=%s 外层=%s'
          % (b_in, b_mid, b_out))
    if b_in and b_mid and b_out:
        print('每处空转次数 = %d × %d × %d = %d'
              % (b_out, b_mid, b_in, b_out * b_mid * b_in))

    # 打印每处循环的三个 bhs 地址（去重）
    uniq = {}
    for (ca, ib, mb, ob) in loops:
        key = (ib.address if ib else 0, mb.address if mb else 0,
               ob.address if ob else 0)
        uniq.setdefault(key, []).append(ca)

    print('\n不同循环骨架 %d 种:' % len(uniq))
    for (ib, mb, ob), cs in sorted(uniq.items()):
        print('  内bhs=0x%08X 中bhs=0x%08X 外bhs=0x%08X  → %d 个调用点'
              % (ib, mb, ob, len(cs)))

    # 汇总可打补丁的 bhs 地址
    print('\n★ 可批量改写的 bhs 地址集合:')
    all_bhs = set()
    for (ib, mb, ob) in uniq:
        for x in (ib, mb, ob):
            if x:
                all_bhs.add(x)
    lst = sorted(all_bhs)
    print('  共 %d 个地址' % len(lst))
    for i in range(0, len(lst), 6):
        print('    ' + ' '.join('0x%08X,' % x for x in lst[i:i + 6]))

    # 存到文件供补丁脚本用
    out = 'spinsites.txt'
    with open(out, 'w') as f:
        f.write('# 内bhs 中bhs 外bhs\n')
        for (ib, mb, ob) in sorted(uniq):
            f.write('0x%08X 0x%08X 0x%08X\n' % (ib, mb, ob))
    print('\n已写出 %s' % out)


if __name__ == '__main__':
    main()
