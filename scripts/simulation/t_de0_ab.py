#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""t_de0_ab.py — 判别实验：DE0(0x20001DE0) = 1(快?) vs 2(慢?) 对忠实闭环的影响

【为什么需要】静态取证发现 DE0 是快1/慢2 模式位，由协议 subtype10 经 fn@0x0803C25E 翻转。
  但 t_enc.py:271 / t_stack_bench.py:205 / t_e2e.py:86 **全部把 DE0 写死为 1** ——
  即历史上所有 v5 提速数据都是在 DE0=1 下测的。
  若"开机快→永久慢"= DE0 从 1 翻到 2，则此前仿真从未测过稳态慢模式。

【判别逻辑】
  - DE0=1 与 DE0=2 跑同一固件、同一目标、同一 K：
      * 若 RESULT tick / mode / steps / arr 明显不同 ⇒ DE0 真参与快慢选择 → 快路径锁定 DE0=1 是一个候选补丁方向
      * 若完全相同 ⇒ DE0 与速度无关（只是设备就绪门）→ H2 证伪，"永久慢"另有机制

【不修改老文件】读取 t_enc.py 源码，把硬编码的 DE0=1 替换为参数化 DE0_VAL，内存编译执行。
  原 t_enc.py 一字未改。

用法:
  python t_de0_ab.py [fw.bin] [max_tick] [目标] [K]
"""

import os
import sys

SRC = 't_enc.py'
TARGET_LINE = "uc.mem_write(0x20001DE0, struct.pack('<I', 1))"


def run_one(de0, argv):
    src = open(SRC, 'r', encoding='utf-8').read()
    if TARGET_LINE not in src:
        raise RuntimeError('t_enc.py 里找不到目标行，可能已改动: %r' % TARGET_LINE)
    src = src.replace(TARGET_LINE,
                      "uc.mem_write(0x20001DE0, struct.pack('<I', DE0_VAL))", 1)
    # 注入 DE0_VAL 到模块顶层（放在 import 后）
    src = src.replace('import struct\n', 'import struct\nDE0_VAL = %d\n' % de0, 1)

    old_argv = sys.argv
    sys.argv = argv
    ns = {'__name__': '__main__', '__file__': SRC}
    print('\n' + '=' * 70)
    print('### DE0 = %d  (argv=%s)' % (de0, argv))
    print('=' * 70)
    try:
        exec(compile(src, SRC + '<de0_%d>' % de0, 'exec'), ns)
    except SystemExit:
        pass
    finally:
        sys.argv = old_argv


def main():
    # 参数继承：本脚本 argv[1:] 原样传给 t_enc
    argv = [SRC] + sys.argv[1:]
    if len(argv) < 5:
        argv = [SRC, 'fw_F051_ver03.bin', '400', '350', '0.02']
    for de0 in (1, 2):
        run_one(de0, argv)


if __name__ == '__main__':
    main()
