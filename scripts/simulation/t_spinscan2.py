#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""t_spinscan2.py — 精确统计「软件忙等空转循环」的三级上界与总量

【模式（已确认）】
  ldr rX,[sp] ; cmp rX,#N3 ; bhs OUT ; ldr ; str 0 ; ldr ; cmp rY,#N2 ; bhs MID ;
  ldr ; str 0 ; ldr ; cmp rZ,#N1 ; bhs IN ; bl 0x0802E5B0 ; ldr ; adds ; str ; b IN

【本脚本】
  1. 对每个 `bl 0x0802E5B0` 调用点，用**向后扫描**的方法找到：
       内层 bhs（离调用最近的那个 bhs）
       中层 bhs（内层之前、上界更大的那个）
       外层 bhs
  2. 读出每个 bhs 前面那条 cmp 的立即数
  3. 汇总：每种 (N1,N2,N3) 组合的次数、总空转次数
  4. 输出可用于批量打补丁的地址表

用法: python t_spinscan2.py
"""
import re
from collections import Counter, defaultdict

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

    def cmp_imm_before(n, maxback=8):
        """从位置 n 往前找最近一条 cmp 的立即数"""
        for k in range(n - 1, max(-1, n - maxback), -1):
            ins = insns[k]
            if ins.mnemonic in ('cmp', 'cmp.w'):
                mm = re.search(r'#(0x[0-9a-fA-F]+)', ins.op_str)
                if mm:
                    return int(mm.group(1), 16)
        return None

    def branch_target(n):
        """bhs 的目标地址"""
        mm = re.match(r'#(0x[0-9a-fA-F]+)', insns[n].op_str)
        return int(mm.group(1), 16) if mm else None

    calls = []
    for n, i in enumerate(insns):
        if i.mnemonic != 'bl':
            continue
        mm = re.match(r'#(0x[0-9a-fA-F]+)', i.op_str)
        if mm and int(mm.group(1), 16) == NOPCALL:
            calls.append(n)

    results = []
    for n in calls:
        # 内层 bhs：往前找最近的 bhs
        ib = None
        for j in range(n, max(-1, n - 10), -1):
            if insns[j].mnemonic == 'bhs':
                ib = j
                break
        if ib is None:
            results.append((insns[n].address, None, None, None, None, None, None))
            continue
        n1 = cmp_imm_before(ib, 8)
        # 中层 bhs：在内层之前找，且其目标地址 != 内层目标
        itgt = branch_target(ib)
        mb = None
        for j in range(ib, max(-1, ib - 25), -1):
            if insns[j].mnemonic == 'bhs' and branch_target(j) != itgt:
                mb = j
                break
        n2 = cmp_imm_before(mb, 10) if mb is not None else None
        # 外层
        mtgt = branch_target(mb) if mb is not None else None
        ob = None
        if mb is not None:
            for j in range(mb, max(-1, mb - 30), -1):
                if insns[j].mnemonic == 'bhs' and branch_target(j) != mtgt:
                    ob = j
                    break
        n3 = cmp_imm_before(ob, 10) if ob is not None else None
        results.append((insns[n].address,
                        insns[ib].address if ib else None, n1,
                        insns[mb].address if mb else None, n2,
                        insns[ob].address if ob else None, n3))

    print('=' * 78)
    print('空转调用点 %d 处' % len(calls))
    print('=' * 78)
    combos = Counter()
    for r in results:
        combos[(r[2], r[4], r[6])] += 1
    print('\n上界组合 (内N1, 中N2, 外N3) → 处数, 每处空转次数, 小计:')
    total = 0
    for (n1, n2, n3), c in combos.most_common():
        if n1 and n2 and n3:
            per = n1 * n2 * n3
            total += per * c
            print('  N1=%-6s N2=%-6s N3=%-4s  ×%-4d  每处=%-10d 小计=%d'
                  % (n1, n2, n3, c, per, per * c))
        else:
            print('  N1=%-6s N2=%-6s N3=%-4s  ×%-4d  (未识别全部上界)'
                  % (n1, n2, n3, c))
    print('\n★ 全部调用点空转总次数 ≈ %d 次' % total)
    print('  @72MHz, 每次空转约 13 指令 → %.1f ms 串行总耗时'
          % (total * 13.0 / 72000000.0 * 1000))

    # 写补丁地址表
    sites = defaultdict(set)
    for (ca, ib, n1, mb, n2, ob, n3) in results:
        if ib:
            sites['inner'].add(ib)
        if mb:
            sites['mid'].add(mb)
        if ob:
            sites['outer'].add(ob)
    with open('spinsites.txt', 'w') as f:
        f.write('# inner_bhs mid_bhs outer_bhs  (addr per line)\n')
        for k in ('inner', 'mid', 'outer'):
            for a in sorted(sites[k]):
                f.write('%s 0x%08X\n' % (k, a))
    print('\n可改写 bhs 地址: inner=%d mid=%d outer=%d  → spinsites.txt'
          % (len(sites['inner']), len(sites['mid']), len(sites['outer'])))


if __name__ == '__main__':
    main()
