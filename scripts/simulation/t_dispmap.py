#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""t_dispmap.py — 类派发完整映射：派发器 → vtable 槽 → 全部调用点

【背景】
  0x20001C4C = 类派发表（7 个类对象指针）
  每个类对象是一个 vtable：+0x00/+0x04/+0x08/+0x0C/... 是函数指针
  0x0802DDxx~0x0802E07x 有一组通用派发器，按 cls 索引取槽再 blx

【本脚本】
  1. 静态识别全部派发器：找形如
       ldr rX, [cls_tbl, idx, lsl #2] ; ldr rX, [rX, #slot] ; blx rX
     的代码块，推出 (派发器起始地址, 槽偏移)
  2. 扫描全部 bl 到这些派发器的调用点，解析调用时 r0/r1/r2 的常量值
  3. 打印「谁调用哪个类的哪个槽」

用法: python t_dispmap.py
"""
import re
import struct

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB, CS_MODE_MCLASS

FW = 'fw_F051_ver03.bin'
BASE = 0x08000000
CLASS_TBL = 0x20001C4C

# boot 后实测的类对象基址（来自 t_classdisp.py）
CLASS_BASE = {
    0: 0x20001C88,
    1: 0x20001B70,
    2: 0x20001BDC,
    3: 0x20001E08,
    4: 0x20001AFC,
    5: 0x20001D78,
    6: 0x20001CF0,
}


def main():
    fw = open(FW, 'rb').read()
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS)
    md.skipdata = True
    insns = list(md.disasm(fw, BASE))
    idx = {i.address: n for n, i in enumerate(insns)}

    # ---------- 1. 找派发器 ----------
    # 特征：ldr.w rX, [rY, rZ, lsl #2]（基址来自 0x20001C4C）+ ldr rX,[rX,#slot] + blx
    dispatchers = []          # (entry_addr, slot_offset)
    for n, i in enumerate(insns):
        if 'lsl #2' not in i.op_str or not i.mnemonic.startswith('ldr'):
            continue
        mem = i.op_str[i.op_str.find('[') + 1:i.op_str.find(']')]
        rb = mem.split(',')[0].strip()
        if not rb.startswith('r'):
            continue
        # 回溯基址
        base_val = None
        for j in range(max(0, n - 30), n):
            prev = insns[j]
            pdst = prev.op_str.split(',')[0].strip() if prev.op_str else ''
            if pdst != rb:
                continue
            if prev.mnemonic.startswith('ldr') and '[pc' in prev.op_str:
                try:
                    imm = int(prev.op_str.split('#')[1].split(']')[0], 0)
                except Exception:
                    continue
                la = ((prev.address + 4) & ~3) + imm
                if BASE <= la < BASE + len(fw) - 3:
                    v = struct.unpack('<I', fw[la - BASE:la - BASE + 4])[0]
                    if v == CLASS_TBL:
                        base_val = v
                        break
        if base_val is None:
            continue
        # 往后找 slot load + blx
        for k in range(n + 1, min(n + 8, len(insns))):
            m = insns[k]
            if m.mnemonic.startswith('ldr') and '#' in m.op_str:
                mm = re.search(r'\[r\d+, #0x([0-9a-fA-F]+)\]', m.op_str)
                if mm:
                    slot = int(mm.group(1), 16)
                    # 紧接着找 blx
                    for z in range(k + 1, min(k + 4, len(insns))):
                        if insns[z].mnemonic == 'blx':
                            dispatchers.append((insns[z].address, slot))
                            break
                    break

    # 派发器地址 = blx 指令地址（hook 点）
    print('=' * 74)
    print('类派发器识别结果：%d 个 blx 点' % len(dispatchers))
    print('=' * 74)
    for (a, slot) in sorted(dispatchers):
        print('  blx @0x%08X  → vtable[cls][+0x%02X]' % (a, slot))

    # ---------- 2. 找每个派发器的调用点与实参 ----------
    blxset = {a: slot for a, slot in dispatchers}
    print('\n' + '=' * 74)
    print('调用点 → (cls, a1, a2)')
    print('=' * 74)
    rows = []
    for n, i in enumerate(insns):
        if i.mnemonic != 'bl':
            continue
        m = re.match(r'#(0x[0-9a-fA-F]+)', i.op_str)
        if not m:
            continue
        tgt = int(m.group(1), 16)
        # 派发器是被 bl 的入口（push 指令地址），需要找到包含该 blx 的函数入口
        for (a, slot) in dispatchers:
            # 派发器函数入口 = 该 blx 之前最近的 push
            ent = a
            for j in range(n, max(-1, n - 200), -1):
                if insns[j].mnemonic in ('push', 'push.w'):
                    ent = insns[j].address
                    break
            if tgt == ent:
                # 回溯 r0/r1/r2 的常量
                regs = {}
                for j in range(max(0, n - 12), n):
                    prev = insns[j]
                    pdst = prev.op_str.split(',')[0].strip() if prev.op_str else ''
                    if pdst not in ('r0', 'r1', 'r2'):
                        continue
                    if prev.mnemonic in ('movs', 'mov') and '#' in prev.op_str:
                        try:
                            regs[pdst] = int(prev.op_str.split('#')[1].strip(), 0)
                        except Exception:
                            pass
                    elif prev.mnemonic.startswith('ldr'):
                        regs[pdst] = 'var'
                    else:
                        regs[pdst] = 'var'
                rows.append((i.address, slot, regs.get('r0', '?'),
                             regs.get('r1', '?'), regs.get('r2', '?')))
                break

    rows.sort(key=lambda x: (x[1], str(x[2])))
    for (a, slot, c, a1, a2) in rows:
        clsname = ''
        if isinstance(c, int) and c in CLASS_BASE:
            clsname = 'cls%d' % c
        print('  0x%08X  槽+0x%02X  cls=%-4s a1=%-4s a2=%-4s %s'
              % (a, slot, c, a1, a2, clsname))

    print('\n' + '=' * 74)
    print('★ 汇总：cls=1（PHASE=6 所在类）的所有调用')
    print('=' * 74)
    for (a, slot, c, a1, a2) in rows:
        if c == 1:
            print('  0x%08X  vtable[1][+0x%02X]  a1=%s a2=%s' % (a, slot, a1, a2))
            print('     → 目标函数 0x%08X'
                  % struct.unpack('<I', fw[(CLASS_BASE[1] + slot) - BASE:
                                          (CLASS_BASE[1] + slot) - BASE + 4])[0])


if __name__ == '__main__':
    main()
