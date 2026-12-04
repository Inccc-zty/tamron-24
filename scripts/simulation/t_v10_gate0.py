#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""t_v10_gate0.py — v10 判别实验: 上层时间门 1 -> 0 (+ 电机沉淀 10 -> 2)

依据（2026-10-21 t_tickbreak 实测）:
  门的真实形态 (以 0x0803A01E 为例):
    0803A012: ldr.w sb, [r4,#0x18]
    0803A016: subs.w sb, r0, sb        ; r0 = -1
    0803A01A: adds.w sb, r8, sb
    0803A01E: cmp.w sb, #0x11          ; <== 门
    0803A022: blt  #0x803a028          ; sb < N 则原地不动(不放行)
    0803A024: movs r0,#4 / strb r0,[r4,#4]   ; 放行: 状态 +1
  => 门 = "已过 tick 数 >= N 才放行". v5 已把 N 从 17/11 改成 1.
     N=1 时 sb=0 仍被 blt 挡住(sb<1) => 还要多等一拍.
     N=0 时 sb>=0 全部放行 => 理论上每个门再省 1 拍.

变体:
  v10  = v5 的 12 字节, 但 9 个门改成 0
  v10s = v10 + 3 处电机沉淀 10 -> 2 (激进档, 可能破坏电机稳定性, 仅作上限探测)

用法: python t_v10_gate0.py [K]
"""
import os
import sys

import t_abc as A

TMP = os.path.join(os.path.dirname(os.path.abspath(__file__)), '_v10_tmp')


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

    def apply_gates(d, val, settle):
        for off in A.GATES:
            assert d[off] == 0xB9 and d[off + 1] == 0xF1 and d[off + 3] == 0x0F, \
                '门字节不符 @%05X: %s' % (off, d[off:off + 4].hex())
            d[off + 2] = val
        for off in A.SETTLE:
            assert d[off] == 0x32 and d[off + 1] == 0x20, '沉淀字节不符 @%05X' % off
            d[off] = settle

    emit('v5', lambda d: apply_gates(d, 1, 10))     # v5 基准
    emit('v10', lambda d: apply_gates(d, 0, 10))    # 门 -> 0
    emit('v10s', lambda d: apply_gates(d, 0, 2))    # 门 -> 0 + 沉淀 -> 2
    return out


def main():
    K = sys.argv[1] if len(sys.argv) > 1 else '0.3'
    vs = build()
    print('变体: ' + ', '.join('%s(CRC %s)' % (n, A.crc32(open(p, 'rb').read()))
                              for n, p in vs.items()))
    names = ('orig', 'v5', 'v10', 'v10s')
    for tgt in (350, 0):
        print('')
        print('=== tgt=%d  (K=%s) ===' % (tgt, K))
        print('  %-6s %-6s %-6s %-6s %-7s %-7s' %
              ('name', 'tick', 'ramp', 'sidx', 'G通过', '电机位'))
        base = None
        for name in names:
            res, txt = A.run(vs[name], tgt, K, '400')
            if not res:
                print('  %-6s FAIL %s' % (name, txt.replace('\n', ' ')[:140]))
                continue
            if name == 'orig':
                base = res['tick']
            ratio = (base / res['tick']) if base and res['tick'] else 0
            print('  %-6s %-6d %-6d %-6d %d/8     %-7s  %s'
                  % (name, res['tick'], res['ramp'], res['sidx'],
                     res['gpass'], res.get('mp', '?'),
                     ('%.2fx' % ratio) if ratio else ''))
            sys.stdout.flush()


if __name__ == '__main__':
    main()
