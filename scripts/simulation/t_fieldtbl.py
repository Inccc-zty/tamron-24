#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""t_fieldtbl.py — dump 协议字段模板表 0x0804DF20，定位索引 0x0E 对应什么

【背景】
  0x08048EBE: bl 0x803E78A(r0=&base[2], r1=模板表, r2=0x0E)
      → 返回 0 时写 0x2000858A = 2 → 0x20008589 = 2
      → 这是 PHASE=6 的前置条件（类1[+0x08] 要求 0x20008589==2）
  所以索引 0x0E 的模板项就是"机身握手命令"的判据。

  已知 0x0804D2E8 是「字段模板 19 项, Σ=109」(见项目记忆)。
  本脚本 dump 0x0804DF20 起的表并解析每一项。

用法: python t_fieldtbl.py [表地址] [项数]
"""
import struct
import sys

FW = 'fw_F051_ver03.bin'
BASE = 0x08000000

TABLES = {
    0x0804DF20: '0x08048EB8 引用的模板表',
    0x0804D2E8: '字段模板 19 项 (Σ=109) — 项目记忆',
    0x0804E3C8: '0x08048F84 引用的表',
    0x0804E3D8: '0x08048F8E 引用的表',
}


def dump_table(addr, n=24):
    fw = open(FW, 'rb').read()
    print('\n=== 表 @0x%08X (%s) ===' % (addr, TABLES.get(addr, '')))
    for i in range(n):
        a = addr + i * 4
        v = struct.unpack('<I', fw[a - BASE:a - BASE + 4])[0]
        tag = ''
        if v == 0xEE:
            tag = ' ← 0xEE 前缀(描述符)'
        elif 0x20000000 <= v < 0x20010000:
            tag = ' ← RAM 地址'
        elif BASE <= v < BASE + len(fw):
            tag = ' ← 代码/数据地址'
        print('  [%2d] 0x%08X  = 0x%08X%s' % (i, a, v, tag))


def main():
    addrs = [int(a, 0) for a in sys.argv[1:]] or list(TABLES.keys())
    for a in addrs:
        dump_table(a)
    # 顺带 dump 0x0804E9D2 附近（之前发现激活函数指针表）
    print('\n=== 0x0804E9C0..0x0804EA20 原始字 ===')
    fw = open(FW, 'rb').read()
    for a in range(0x0804E9C0, 0x0804EA20, 4):
        v = struct.unpack('<I', fw[a - BASE:a - BASE + 4])[0]
        print('  0x%08X = 0x%08X' % (a, v))


if __name__ == '__main__':
    main()
