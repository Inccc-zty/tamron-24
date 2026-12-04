#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""t_tickbreak.py — 每拍轨迹拆解 (A3)

目的: 回答 "v5 到达只需 38 拍, 但这 38 拍分别被什么占用? 还有没有软件残余可砍?"

手法: 零改动复用 t_enc —— 它的 LOG 是模块级全局(第 80 行), main() 跑完后直接读
      LOG = [(t, 上层状态, snap字典), ...], 每拍一条.
      不修改 t_enc.py 一个字节.

输出:
  1. 上层状态停留分布 (每态停留几拍)
  2. sidx 推进拍 vs 静止拍
  3. 静止拍连续段 (这些就是"拍数肉"的候选)

用法: python t_tickbreak.py <fw.bin> [max_tick] [tgt] [K]
"""
import io
import sys
from contextlib import redirect_stdout

FW = sys.argv[1] if len(sys.argv) > 1 else 'fw_F051_ver03.bin'
MAXT = sys.argv[2] if len(sys.argv) > 2 else '400'
TGT = sys.argv[3] if len(sys.argv) > 3 else '350'
K = sys.argv[4] if len(sys.argv) > 4 else '0.3'

sys.argv = ['t_enc.py', FW, MAXT, TGT, K]
import t_enc as TE  # noqa: E402


def main():
    buf = io.StringIO()
    with redirect_stdout(buf):
        TE.main()

    LOG = TE.LOG
    WAIT_ST = getattr(TE, 'WAIT_ST', set())
    if not LOG:
        print('LOG 为空, t_enc 可能提前退出')
        return

    print('=== 每拍轨迹拆解 ===')
    print('固件: %s   目标=%s   共 %d 拍   (K=%s)' % (FW, TGT, len(LOG), K))
    print('等位态集合 WAIT_ST = %s' % sorted(hex(x) for x in WAIT_ST))
    print('')

    # ---- 1. 上层状态停留分布 ----
    dwell = {}
    for (t, ucur, s) in LOG:
        dwell[ucur] = dwell.get(ucur, 0) + 1
    print('--- 1) 上层状态停留拍数 ---')
    for st in sorted(dwell):
        tag = ' [等位]' if st in WAIT_ST else ''
        print('  0x%02X : %3d 拍%s' % (st, dwell[st], tag))
    total_wait = sum(v for k, v in dwell.items() if k in WAIT_ST)
    print('  等位合计 = %d 拍 / 总 %d 拍 (%.0f%%)'
          % (total_wait, len(LOG), 100.0 * total_wait / len(LOG)))
    print('')

    # ---- 2. sidx 推进 vs 静止 ----
    advance = []       # (t, 上层, sidx_old, sidx_new, rem_new, b8_new)
    still = []
    prev = None
    for (t, ucur, s) in LOG:
        if prev is not None:
            if s['sidx'] != prev['sidx']:
                advance.append((t, ucur, prev['sidx'], s['sidx'], s['rem'], s['b8']))
            else:
                still.append((t, ucur, s['sidx'], s['b8'], s['rem']))
        prev = s

    print('--- 2) sidx 推进 / 静止 ---')
    print('  推进拍 = %d   静止拍 = %d   (总 %d)' % (len(advance), len(still), len(LOG)))
    print('  推进明细(前40):')
    print('    t    上层  sidx:旧->新   rem      b8')
    for r in advance[:40]:
        print('    %-4d 0x%02X  %3d->%-3d  %-8d %-7d' % r)
    print('  静止拍明细(前40):')
    print('    t    上层  sidx   b8     rem')
    for r in still[:40]:
        print('    %-4d 0x%02X  %-4d  %-6d %-7d' % r)
    print('')

    # ---- 3. 静止连续段 ----
    still_t = set(r[0] for r in still)
    runs = []
    seg = []
    for (t, ucur, s) in LOG:
        if t in still_t:
            seg.append((t, ucur))
        else:
            if seg:
                runs.append(seg)
                seg = []
    if seg:
        runs.append(seg)

    print('--- 3) 静止连续段 (候选"拍数肉") ---')
    runs.sort(key=len, reverse=True)
    for r in runs[:12]:
        states = sorted(set(hex(u) for _, u in r))
        print('  t=%d..%d  长 %d 拍   上层=%s'
              % (r[0][0], r[-1][0], len(r), states))
    print('  静止段总长 = %d 拍' % sum(len(r) for r in runs))
    print('')

    # ---- 4. 终点信息 ----
    fin = LOG[-1][2]
    print('--- 4) 终拍快照 ---')
    for k in ('mode', 'steps', 'sidx', 'rem', 'pos', 'tgt', 'b8', 'arr'):
        print('  %-6s = %s' % (k, fin.get(k)))
    print('  上层终态 = 0x%02X' % LOG[-1][1])
    print('')

    # ---- 5. APER 斜坡关键字 ----
    # 依据 0x08036D20/0x08036DE2 反汇编:
    #   [+0x124] = [+0x128]/[+0xBC]  (每拍增量 = 总变化 / [+0xBC])
    #   => 拍数 ≈ [+0xBC]  => 找它的写者 = 找"拍数"的真正设定点
    print('--- 5) APER 斜坡关键字 (终值, 有符号) ---')
    APER = getattr(TE, 'APER', None)
    KEYS = [(0xA8, '?'), (0xAC, '跟踪误差'), (0xB8, '位置命令'),
            (0xBC, '计划拍数?'), (0xC0, 'sidx'), (0xCC, '目标变化量'),
            (0x108, '步增量'), (0x11C, '分支标志'), (0x120, '下限'),
            (0x124, '每拍增量'), (0x128, '总变化'), (0x12C, '?'),
            (0x130, '推进标志'), (0x138, '减速曲线'), (0x13C, '总距离'),
            (0x149, '到位')]
    if APER:
        for off, name in KEYS:
            try:
                v = TE.s32(TE.rd(APER + off))
            except Exception:
                v = 'ERR'
            print('  [+0x%03X] %-10s = %s' % (off, name, v))
    else:
        print('  (TE.APER 不可用)')


if __name__ == '__main__':
    main()
