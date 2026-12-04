#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""t_globalspin.py — ★ 全局「软件忙等」补丁实验

【核心发现（2026-10-20 实证）】
  全固件 99 处 `bl 0x0802E5B0`（= nop; bx lr）纯空转调用点，
  构成 69 个不同循环骨架，横跨 0x0802Bxxx ~ 0x0804Exxx。
  上界组合（内/中/外）：
      1000×1000×100  ×12    每处 1 亿次
      1000×1000×500  ×2     每处 5 亿次
      1000×1000×10   ×15    每处 1000 万次
      1000×1000×20   ×7     每处 2000 万次
      ...
  ★ 这些是纯软件忙等，不是硬件等待 —— 限制速度的是它们，不是电机。

【本实验】
  把所有「跳出空转循环」的 16-bit bhs 分支改写成无条件 b，
  让这些循环各自立刻退出，然后：
    1. 跑握手状态机 0x08048D52，看能否走完并把 0x2000858A 推到 2
    2. 看 PHASE 能否变 6、iris_start 是否被调用
    3. 统计总指令数下降幅度

【编码（16-bit Thumb-2）】
  B<cond> 16-bit:  1101 cond offset8   target = PC+4 + off8*2
  B       16-bit:  11100 offset11      target = PC+4 + off11*2
  → 只需把高 5 位 1101 改 11100，偏移扩成 11 位（本固件分支距离都放得下）

【重要】只改仿真器内存；不写固件文件；不涉及任何硬件写入/擦除。

用法: python t_globalspin.py [mode]
  mode = inner | mid | outer | all
"""
import struct
import sys
import time
from collections import Counter

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB, CS_MODE_MCLASS

from proto_sim import ProtoSim
from unicorn import UC_HOOK_CODE

FW = 'fw_F051_ver03.bin'
BASE = 0x08000000
NOPCALL = 0x0802E5B0
HSM = 0x08048D52
PHASE = 0x20008577
S89 = 0x20008589
S8A = 0x2000858A
CLS1_P6 = 0x08033777
IRIS_START = 0x08034ED0
SAFE = 0x0802E41C


def collect_sites():
    """扫出所有空转循环的三级 bhs 地址"""
    fw = open(FW, 'rb').read()
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS)
    md.skipdata = True
    insns = list(md.disasm(fw, BASE))

    def tgt_of(n):
        import re
        mm = re.match(r'#(0x[0-9a-fA-F]+)', insns[n].op_str)
        return int(mm.group(1), 16) if mm else None

    sites = {'inner': set(), 'mid': set(), 'outer': set()}
    for n, i in enumerate(insns):
        if i.mnemonic != 'bl':
            continue
        import re
        mm = re.match(r'#(0x[0-9a-fA-F]+)', i.op_str)
        if not (mm and int(mm.group(1), 16) == NOPCALL):
            continue
        ib = None
        for j in range(n, max(-1, n - 10), -1):
            if insns[j].mnemonic == 'bhs':
                ib = j
                break
        if ib is None:
            continue
        sites['inner'].add(insns[ib].address)
        itgt = tgt_of(ib)
        mb = None
        for j in range(ib, max(-1, ib - 25), -1):
            if insns[j].mnemonic == 'bhs' and tgt_of(j) != itgt:
                mb = j
                break
        if mb is None:
            continue
        sites['mid'].add(insns[mb].address)
        mtgt = tgt_of(mb)
        for j in range(mb, max(-1, mb - 30), -1):
            if insns[j].mnemonic == 'bhs' and tgt_of(j) != mtgt:
                sites['outer'].add(insns[j].address)
                break
    return sites


def make_uncond_b(addr, target):
    off = target - (addr + 4)
    if off % 2 or not (0 <= off // 2 < 0x800):
        return None
    return 0xE000 | (off // 2)


def apply_patch(uc, sites, mode):
    """把指定层级的 bhs 改成无条件 b。返回 (成功数, 失败列表)"""
    import re
    fw = open(FW, 'rb').read()
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS)
    md.skipdata = True
    allins = {i.address: i for i in md.disasm(fw, BASE)}

    ok = 0
    fails = []
    for level in ('inner', 'mid', 'outer'):
        if mode != 'all' and mode != level:
            continue
        for a in sorted(sites[level]):
            ins = allins.get(a)
            if ins is None:
                fails.append((a, 'no-insn'))
                continue
            mm = re.match(r'#(0x[0-9a-fA-F]+)', ins.op_str)
            if not mm:
                fails.append((a, 'no-target'))
                continue
            tgt = int(mm.group(1), 16)
            new = make_uncond_b(a, tgt)
            if new is None:
                fails.append((a, 'range'))
                continue
            uc.mem_write(a, struct.pack('<H', new))
            ok += 1
    return ok, fails


def run(mode, limit=40000):
    ps = ProtoSim(FW)
    assert ps.boot(), 'boot 失败'
    uc = ps.uc
    cnt = {'nop': 0, 'iris': 0}

    def on_code(u, addr, size, user):
        if addr == NOPCALL:
            cnt['nop'] += 1
        elif addr == IRIS_START:
            cnt['iris'] += 1

    uc.hook_add(UC_HOOK_CODE, on_code, begin=NOPCALL, end=NOPCALL)
    uc.hook_add(UC_HOOK_CODE, on_code, begin=IRIS_START, end=IRIS_START)

    sites = collect_sites()
    nok, fails = apply_patch(uc, sites, mode)

    c0 = ps.sim.cycles
    t0 = time.time()
    ok, ret = ps.call(HSM, (6,), limit=limit)
    dt = time.time() - t0
    ins = ps.sim.cycles - c0
    res = {'mode': mode, 'patched': nok, 'fails': fails, 'ok': ok, 'ret': ret,
           'ins': ins, 'nop': cnt['nop'], 'dt': dt,
           's89': ps.rd(S89, 1), 's8a': ps.rd(S8A, 1),
           'phase': ps.rd(PHASE, 1)}

    if res['s89'] == 2:
        ok2, ret2 = ps.call(CLS1_P6, (0, 0), limit=8000)
        res['phase'] = ps.rd(PHASE, 1)
        res['iris'] = cnt['iris']
        res['p6ok'] = ok2
    return res, ps


def main():
    mode = sys.argv[1] if len(sys.argv) > 1 else 'inner'
    print('=' * 78)
    print('全局空转补丁实验  mode=%s' % mode)
    print('=' * 78)
    res, ps = run(mode)
    print('  改写 bhs 数=%d (失败 %d)' % (res['patched'], len(res['fails'])))
    if res['fails'][:5]:
        print('  失败样例:', res['fails'][:5])
    print('  握手状态机: ok=%s ret=%s 指令=%d 空转=%d 耗时=%.2fs'
          % (res['ok'], res['ret'], res['ins'], res['nop'], res['dt']))
    print('  S89=%d S8A=%d PHASE=%d' % (res['s89'], res['s8a'], res['phase']))
    if res['s89'] == 2:
        print('  ★★ S89==2 → 类1[+0x08] ok=%s  PHASE=%d  iris_start=%d'
              % (res.get('p6ok'), res['phase'], res.get('iris', 0)))
    else:
        raw = bytes(ps.uc.mem_read(0x20001E80, 32))
        print('  字段区: %s |%s|'
              % (raw.hex(' '),
                 ''.join(chr(b) if 32 <= b < 127 else '.' for b in raw)))
    print('\nRESULT mode=%s ins=%d nop=%d s89=%d phase=%d'
          % (mode, res['ins'], res['nop'], res['s89'], res['phase']))


if __name__ == '__main__':
    main()
