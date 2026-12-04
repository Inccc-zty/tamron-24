#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""t_actref.py — 扫描 ROM 对激活函数 0x0802BDE2(/3) 的引用，并 dump messageType 表 0x0804C668"""
import struct

FW = 'fw_F051_ver03.bin'
BASE = 0x08000000
ACT = 0x0802BDE2
MTBL = 0x0804C668
CTBL = 0x0804C568


def main():
    fw = open(FW, 'rb').read()
    tgt = {struct.pack('<I', ACT), struct.pack('<I', ACT | 1)}
    hits = []
    for off in range(0, len(fw) - 4, 4):
        if fw[off:off + 4] in tgt:
            hits.append(BASE + off)
    print('ROM 中引用 0x%08X 的 4 字节对齐地址:' % ACT)
    for h in hits:
        print('  0x%08X' % h)
    if not hits:
        print('  (无 — 激活函数不经 ROM 常量指针表引用，应是运行时注册到 RAM 事件表)')

    print('\n=== messageType 表 0x%08X (idx->handler) ===' % MTBL)
    for idx in range(0x20):
        v = struct.unpack('<I', fw[MTBL - BASE + idx * 4: MTBL - BASE + idx * 4 + 4])[0]
        if BASE <= v < BASE + 0x60000:
            mark = '  <<< 激活函数!' if (v & ~1) == ACT else ''
            print('  idx=%02X -> 0x%08X%s' % (idx, v, mark))

    print('\n=== 内层命令表 0x%08X (idx->handler) ===' % CTBL)
    for idx in range(0x20):
        v = struct.unpack('<I', fw[CTBL - BASE + idx * 4: CTBL - BASE + idx * 4 + 4])[0]
        if BASE <= v < BASE + 0x60000:
            mark = '  <<< 激活函数!' if (v & ~1) == ACT else ''
            print('  idx=%02X -> 0x%08X%s' % (idx, v, mark))


if __name__ == '__main__':
    main()
