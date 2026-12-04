#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""t_v12_split.py — 拆分 v5 的两个成分, 查明 3.74x 到底来自哪一半

本回合的意外（2026-10-21）:
  v11 (把 9 个门的 blt 全改 nop, 门彻底失效) 实测 tick 仍是 38/37, 与 v5 完全相同,
  且 G 8/8、电机位 -70 全部正常。
  => 9 个时间门在 t_enc 的度量下可能**毫无贡献**, 3.74x 可能全来自 3 处电机沉淀(50->10)。

变体:
  orig  原版
  v5    9 门(N=1) + 3 沉淀(10)     <- 现有补丁
  g9    只有 9 门(N=1), 沉淀保持 50
  s3    只有 3 沉淀(10), 门保持 17/11

判读:
  - s3 的 tick ≈ 38 且 g9 的 tick ≈ 142  => 门无用, v5 可精简为 3 字节(更安全)
  - g9 有明显收益                        => 门有效, v5 的 12 字节都必要
  - 两者各占一部分                       => 相加才得 38

用法: python t_v12_split.py [K]
"""
import os
import sys

import t_abc as A

TMP = os.path.join(os.path.dirname(os.path.abspath(__file__)), '_v12_tmp')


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

    def gates(d, val):
        for off in A.GATES:
            assert d[off] == 0xB9 and d[off + 1] == 0xF1 and d[off + 3] == 0x0F, \
                '门字节不符 @%05X' % off
            d[off + 2] = val

    def settle(d, val):
        for off in A.SETTLE:
            assert d[off] == 0x32 and d[off + 1] == 0x20, '沉淀字节不符 @%05X' % off
            d[off] = val

    emit('orig', lambda d: None)
    emit('v5', lambda d: (gates(d, 1), settle(d, 10)))
    emit('g9', lambda d: gates(d, 1))            # 只改门
    emit('s3', lambda d: settle(d, 10))          # 只改沉淀
    return out


def main():
    K = sys.argv[1] if len(sys.argv) > 1 else '0.3'
    vs = build()
    print('变体: ' + ', '.join('%s(CRC %s)' % (n, A.crc32(open(p, 'rb').read()))
                              for n, p in vs.items()))
    for tgt in (350, 0):
        print('')
        print('=== tgt=%d  (K=%s) ===' % (tgt, K))
        print('  %-6s %-6s %-6s %-7s %-7s %-7s' %
              ('name', 'tick', 'ramp', 'G通过', '电机位', '比值'))
        base = None
        for name in ('orig', 'v5', 'g9', 's3'):
            res, txt = A.run(vs[name], tgt, K, '400')
            if not res:
                print('  %-6s FAIL %s' % (name, txt.replace('\n', ' ')[:130]))
                continue
            if name == 'orig':
                base = res['tick']
            ratio = (base / res['tick']) if base and res['tick'] else 0
            print('  %-6s %-6d %-6d %d/8     %-7s %s'
                  % (name, res['tick'], res['ramp'], res['gpass'],
                     res.get('mp', '?'), ('%.2fx' % ratio) if ratio else ''))
            sys.stdout.flush()


if __name__ == '__main__':
    main()
