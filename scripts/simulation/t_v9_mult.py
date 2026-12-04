#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""t_v9_mult.py — v9 判别实验: mult 上钳 5 -> 50

背景（H8 从未测过）:
  0x080351BA 计算步倍率 mult, 末尾钳位:
    0x08035214  cmp r3,#2 / 0x08035218 movs r3,#1   -> 下钳 1
    0x0803521A  cmp r3,#6 / 0x0803521E movs r3,#5   -> 上钳 5
  机器码 0x0803521E = 05 23 (movs r3,#5), 改成 32 23 (movs r3,#50) 只动 1 字节。

判别逻辑 (依据「只有拍数影响 tick」):
  - 若运行时 mult 真实值 >5 被钳住 => 放宽到 50 后每步更远 => 步数减 => tick 降
  - 若 tick 不变                  => mult 从未触顶(真实值<=5), 此路不通, 须改公式输入

v9 = v5 的 12 字节 + 1 字节 (0x3521E: 05 -> 32)

用法: python t_v9_mult.py [K]
"""
import os
import sys

import t_abc as A

MULT_CLAMP_OFF = 0x3521E
# ★ 独立临时目录: 不与 t_abc.py 的 _abc_tmp 共用, 避免 t_abc 结束时
#   rmtree 把本脚本正在用的固件删掉(2026-10-21 踩过)
TMP = os.path.join(os.path.dirname(os.path.abspath(__file__)), '_v9_tmp')


def build():
    os.makedirs(TMP, exist_ok=True)
    src = open(A.SRC, 'rb').read()
    out = {}

    def emit(name, fn):
        d = bytearray(src)
        fn(d)
        p = os.path.join(TMP, name + '.bin')
        open(p, 'wb').write(d)
        out[name] = p

    emit('orig', lambda d: None)

    def p_v5(d):
        for off in A.GATES:
            assert d[off] == 0xB9 and d[off + 1] == 0xF1 and d[off + 3] == 0x0F, \
                '门字节不符 @%05X' % off
            d[off + 2] = 1
        for off in A.SETTLE:
            assert d[off] == 0x32 and d[off + 1] == 0x20, '沉淀字节不符 @%05X' % off
            d[off] = 10

    emit('v5', p_v5)

    def p_v9(d):
        p_v5(d)
        assert d[MULT_CLAMP_OFF] == 0x05 and d[MULT_CLAMP_OFF + 1] == 0x23, \
            'mult 上钳字节不符 @%05X: %s' % (MULT_CLAMP_OFF,
                                             d[MULT_CLAMP_OFF:MULT_CLAMP_OFF + 2].hex())
        d[MULT_CLAMP_OFF] = 0x32          # movs r3,#50

    emit('v9', p_v9)
    return out


def main():
    K = sys.argv[1] if len(sys.argv) > 1 else '0.3'
    vs = build()
    print('变体: ' + ', '.join('%s(CRC %s)' % (n, A.crc32(open(p, 'rb').read()))
                              for n, p in vs.items()))
    for tgt in (350, 0):
        print('')
        print('=== tgt=%d  (K=%s) ===' % (tgt, K))
        print('  %-6s %-6s %-6s %-6s %-7s %-6s' % ('name', 'tick', 'ramp', 'sidx', 'G通过', '电机位'))
        for name in ('orig', 'v5', 'v9'):
            res, txt = A.run(vs[name], tgt, K, '400')
            if not res:
                print('  %-6s FAIL %s' % (name, txt.replace('\n', ' ')[:140]))
                continue
            print('  %-6s %-6d %-6d %-6d %d/8     %s'
                  % (name, res['tick'], res['ramp'], res['sidx'],
                     res['gpass'], res.get('mp', '?')))
            sys.stdout.flush()


if __name__ == '__main__':
    main()
