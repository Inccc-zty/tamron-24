#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""t_callers.py — 可靠的调用者查找（capstone 全量反汇编，替代手写 BL 解码）

**为什么要重写**：手写 Thumb-2 BL 位域解码错了一次
（把 `b3 & 0xC0 == 0x80` 当成 BL 的判据，实际应该是 `b3 & 0xD0 == 0xD0`），
导致 `0x0804944E` 明明有 `bl 0x8049a1a` 却被扫成 0 处。
用 capstone 就不会错。

用法:
  python t_callers.py 08049444              # 查直接 bl 调用
  python t_callers.py 08049444 --ptr        # 同时查函数指针（字面量池）
"""
import struct
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB, CS_MODE_MCLASS

FW = 'fw_F051_ver03.bin'
BASE = 0x08000000


def all_insns():
    fw = open(FW, 'rb').read()
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS)
    # 必须开 skipdata: 固件里混着大量数据/字面量池,
    # 关掉的话 capstone 遇到第一个非法半字就整体停住 (曾只解出 1940 条就断)
    md.skipdata = True
    return list(md.disasm(fw, BASE)), fw


def find_bl(target, insns):
    """直接 bl / b.w / blx 到 target 的所有调用点"""
    hits = []
    tgt = target & ~1
    for i in insns:
        if i.mnemonic in ('bl', 'blx', 'b.w', 'b'):
            op = i.op_str
            if op.startswith('#'):
                try:
                    dst = int(op[1:], 0) & ~1
                except ValueError:
                    continue
                if dst == tgt:
                    hits.append((i.address, i.mnemonic))
    return hits


def find_ptr(target, fw):
    """字面量池里等于 target 或 target|1 的位置"""
    hits = []
    for off in range(0, len(fw) - 4, 4):
        v = struct.unpack('<I', fw[off:off + 4])[0]
        if v in (target & ~1, (target & ~1) | 1):
            hits.append((BASE + off, v))
    return hits


def main():
    if len(sys.argv) < 2:
        print(__doc__)
        return
    target = int(sys.argv[1], 16)
    want_ptr = '--ptr' in sys.argv
    insns, fw = all_insns()
    print('固件共 %d 条指令' % len(insns))
    print()
    print('=== 直接调用 (bl/blx/b) → 0x%08X ===' % target)
    bl = find_bl(target, insns)
    if bl:
        for a, m in bl:
            print('  %08X  %s' % (a, m))
    else:
        print('  无')
    if want_ptr:
        print()
        print('=== 函数指针 (字面量池) ===')
        ptr = find_ptr(target, fw)
        if ptr:
            for a, v in ptr:
                print('  %08X  = %08X' % (a, v))
        else:
            print('  无')
    print()
    print('RESULT bl=%d ptr=%d' % (len(bl), len(find_ptr(target, fw)) if want_ptr else -1))


if __name__ == '__main__':
    main()
