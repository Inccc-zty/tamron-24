#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""t_unlock_scan.py — 批量扫 type=0x03 命令的 mode 字段, 对比上层序列/到达tick/模式位

复用 t_unlock_drive.Unlock（= t_stack_bench.Run 已验证驱动循环 + PHASE=6 解锁）。
每个 mode 一行: 看 mode_cmd / mode_dd / tgt / 到达tick / 序列是否与原版(7)不同。

用法: python t_unlock_scan.py
"""
import sys
import t_unlock_drive as U

MODES = [7, 3, 4, 9, 0xA, 0x34, 0x36, 0x0C, 0x13]


def main():
    print('%-5s %-5s %-4s %-5s %-6s %-8s %-6s %-8s %s'
          % ('mode', 'm_cmd', 'm_dd', 'm_ctx', 'tgt', 'arrive', 'nop', 'ins(M)', 'seq'))
    for m in MODES:
        try:
            r = U.Unlock(target=350, mode=m).run()
        except Exception as e:
            print('%-5s ERROR %s' % (m, e))
            continue
        seq = ','.join('%X' % s for s in r['seq'])
        print('%-5d %-5d %-4d %-5d %-6d %-8s %-6d %-8.0f %s'
              % (m, r['mode_cmd'], r['mode_dd'], r['mode_ctx'], r['tgt'],
                 r['arrive'], r['nop'], r['ins'] / 1e6, seq[:80]))


if __name__ == '__main__':
    main()
