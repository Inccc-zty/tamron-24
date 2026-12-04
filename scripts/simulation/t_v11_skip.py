#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""t_v11_skip.py — v11 判别实验: 干掉门的 blt, 让状态机同一 ms 内连跳

依据（2026-10-21 反汇编 + v10 实测）:
  门形态: cmp.w sb,#N ; blt <原地>   (sb = 已过 tick 数, 同 ms 内恒为 -1)
  v10 (N=0) 实测与 v5 (N=1) 完全相同 => 因为 sb=-1 时 blt 仍挡, 必等下一 ms。
  => 唯一能让"一次调用推进多个状态"的办法 = 干掉 blt 本身(改成 nop),
     使状态推进无条件执行。

风险与预期（t_enc 架构限制，务必看清）:
  t_enc 每个循环只调 1 次状态机 + 1 次 IRIS_TICK。
  若状态机一次跑完 30 态而电机只推进 1 拍, 位置必然对不上
  => t_enc 里**预计 G 检查下降 / 电机位异常 / 甚至跑满 max_tick**。
  这**不能**证明真机不行 —— 真机主循环 ~165 圈/ms, 状态机与电机都在同一 ms 内多次推进。
  本实验的真正目的: (a) 看 tick 是否大降(证明"等待"是唯一开销);
                     (b) 记录 t_enc 的能力边界, 不把它当作真机判据。

用法: python t_v11_skip.py [K]
"""
import os
import sys

import t_abc as A

TMP = os.path.join(os.path.dirname(os.path.abspath(__file__)), '_v11_tmp')
NOP = b'\x00\xbf'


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
            assert d[off] == 0xB9 and d[off + 1] == 0xF1 and d[off + 3] == 0x0F
            d[off + 2] = 1
        for off in A.SETTLE:
            assert d[off] == 0x32 and d[off + 1] == 0x20
            d[off] = 10

    emit('v5', p_v5)

    def p_v11(d):
        p_v5(d)
        for off in A.GATES:
            blt = off + 4
            assert d[blt + 1] == 0xDB, \
                '不是 blt @%05X: %s' % (blt, d[blt:blt + 2].hex())
            d[blt:blt + 2] = NOP          # blt -> nop: 无条件推进状态

    emit('v11', p_v11)
    return out


def main():
    K = sys.argv[1] if len(sys.argv) > 1 else '0.3'
    vs = build()
    print('变体: ' + ', '.join('%s(CRC %s)' % (n, A.crc32(open(p, 'rb').read()))
                              for n, p in vs.items()))
    for tgt in (350, 0):
        print('')
        print('=== tgt=%d  (K=%s) ===' % (tgt, K))
        print('  %-6s %-6s %-6s %-6s %-7s %-7s %-7s' %
              ('name', 'tick', 'ramp', 'sidx', 'G通过', '电机位', '比值'))
        base = None
        for name in ('orig', 'v5', 'v11'):
            res, txt = A.run(vs[name], tgt, K, '400')
            if not res:
                print('  %-6s FAIL %s' % (name, txt.replace('\n', ' ')[:130]))
                continue
            if name == 'orig':
                base = res['tick']
            ratio = (base / res['tick']) if base and res['tick'] else 0
            print('  %-6s %-6d %-6d %-6d %d/8     %-7s %s'
                  % (name, res['tick'], res['ramp'], res['sidx'],
                     res['gpass'], res.get('mp', '?'),
                     ('%.2fx' % ratio) if ratio else ''))
            sys.stdout.flush()


if __name__ == '__main__':
    main()
