#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""t_cls1caller.py — 找「调用类1 的方法」的调用点

【原理】
  类派发器 = 一组函数，签名 (cls, arg1, arg2)。
  已知其中 3 个（来自 t_dispmap / t_vtdisp）：
      0x0802DD90 → vtable[cls][+0x00]
      0x0802DE0A → vtable[cls][+0x04]
      0x0802DE4C → vtable[cls][+0x08]
      0x0802E046 → vtable[cls][+0x2C]
      0x0802DFF4 → vtable[cls][+0x24]
  ★ 类1[+0x08] = 0x08033777 = 唯一写 PHASE=6 的函数
  所以要找：哪个调用点以 r0=1 调用了「槽 +0x08 的派发器」。

【方法】
  1. 静态找出所有派发器函数入口（函数头是 push，随后 ldr 表基址 + ldr 槽 + blx）
  2. 扫描所有 bl 到派发器的调用点，回溯 r0 的常量值
  3. 打印 cls==1 的调用点

用法: python t_cls1caller.py
"""
import re
import struct

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB, CS_MODE_MCLASS

FW = 'fw_F051_ver03.bin'
BASE = 0x08000000
CLASS_TBL = 0x20001C4C

CLASS_BASE = {0: 0x20001C88, 1: 0x20001B70, 2: 0x20001BDC, 3: 0x20001E08,
              4: 0x20001AFC, 5: 0x20001D78, 6: 0x20001CF0}


def main():
    fw = open(FW, 'rb').read()
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS)
    md.skipdata = True
    insns = list(md.disasm(fw, BASE))

    # ---- 1. 找派发器函数（push.. blx [rX,#slot]）----
    # 用已知模式：ldr.w rX,[pc,#imm] 取 0x20001C4C；之后 ldr rX,[rX,#slot]；blx rX
    entries = {}      # 函数入口 -> 槽偏移
    for n, i in enumerate(insns):
        if i.mnemonic not in ('push', 'push.w'):
            continue
        ent = i.address
        # 往后 40 条里找 0x20001C4C 基址 + 槽 + blx
        for k in range(n, min(n + 40, len(insns))):
            m = insns[k]
            if m.mnemonic.startswith('ldr') and '[pc' in m.op_str:
                try:
                    imm = int(m.op_str.split('#')[1].split(']')[0], 0)
                except Exception:
                    continue
                la = ((m.address + 4) & ~3) + imm
                if BASE <= la < BASE + len(fw) - 3:
                    v = struct.unpack('<I', fw[la - BASE:la - BASE + 4])[0]
                    if v != CLASS_TBL:
                        continue
                    # 找槽 load + blx
                    for z in range(k + 1, min(k + 6, len(insns))):
                        mm = insns[z]
                        sr = re.search(r'\[r\d+, #0x([0-9a-fA-F]+)\]', mm.op_str)
                        if sr and mm.mnemonic.startswith('ldr'):
                            slot = int(sr.group(1), 16)
                            for y in range(z + 1, min(z + 4, len(insns))):
                                if insns[y].mnemonic == 'blx':
                                    entries[ent] = slot
                                    break
                            break
                    break
            if m.mnemonic in ('pop', 'pop.w') and k > n + 2:
                break

    print('=' * 74)
    print('派发器函数（入口 → 槽）共 %d 个' % len(entries))
    print('=' * 74)
    for e, s in sorted(entries.items()):
        print('  0x%08X → vtable[cls][+0x%02X]' % (e, s))

    # ---- 2. 找调用点 ----
    print('\n' + '=' * 74)
    print('调用点（含 cls 常量）')
    print('=' * 74)
    hits = []
    for n, i in enumerate(insns):
        if i.mnemonic != 'bl':
            continue
        m = re.match(r'#(0x[0-9a-fA-F]+)', i.op_str)
        if not m:
            continue
        tgt = int(m.group(1), 16)
        if tgt not in entries:
            continue
        # 回溯 r0
        cls = None
        a1 = None
        for j in range(max(0, n - 10), n):
            prev = insns[j]
            pdst = prev.op_str.split(',')[0].strip() if prev.op_str else ''
            if pdst == 'r0' and prev.mnemonic in ('movs', 'mov'):
                try:
                    cls = int(prev.op_str.split('#')[1].strip(), 0)
                except Exception:
                    cls = 'var'
            if pdst == 'r1' and prev.mnemonic in ('movs', 'mov'):
                try:
                    a1 = int(prev.op_str.split('#')[1].strip(), 0)
                except Exception:
                    a1 = 'var'
        slot = entries[tgt]
        hits.append((i.address, slot, cls, a1, tgt))

    for (a, slot, cls, a1, tgt) in hits:
        mark = ''
        if cls == 1:
            mark = '  ★★ cls=1'
        print('  0x%08X  bl 0x%08X  槽+0x%02X  cls=%-4s a1=%-4s%s'
              % (a, tgt, slot, cls, a1, mark))

    print('\n' + '=' * 74)
    print('★ cls=1 的全部调用（PHASE=6 在 +0x08 槽）')
    print('=' * 74)
    # vtable 在 RAM，用 boot 后实测值
    VT1 = {0x00: 0x080336E1, 0x04: 0x0803374D, 0x08: 0x08033777,
           0x0C: 0x0803380D, 0x10: 0x0803383B, 0x14: 0x08033907,
           0x18: 0x0803390D, 0x1C: 0x08033933, 0x20: 0x08033939,
           0x24: 0x0803393F, 0x28: 0x08033A59, 0x2C: 0x08033A8F}
    for (a, slot, cls, a1, tgt) in hits:
        if cls != 1:
            continue
        fn = VT1.get(slot, 0)
        print('  0x%08X  vtable[1][+0x%02X] = 0x%08X   a1=%s'
              % (a, slot, fn, a1))
        n_at = next(n for n, x in enumerate(insns) if x.address == a)
        for j in range(max(0, n_at - 8), min(len(insns), n_at + 3)):
            k = insns[j]
            mk = ' <<<' if k.address == a else ''
            print('      %08X  %-10s %-28s%s'
                  % (k.address, k.bytes.hex(), k.mnemonic + ' ' + k.op_str, mk))
        print()


if __name__ == '__main__':
    main()
