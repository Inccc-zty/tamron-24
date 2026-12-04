#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""t_span_scan.py — 跨度 × 拍数 关系扫描（判定"每拍一步"限速）

背景（2026-10-21 发现）：
  v8(=v5+1字节砍拍内空转) 在忠实闭环上与 v5 tick 完全相同(38) =>
  **拍内指令数不影响 tick，只有"拍数"才影响 tick**。
  于是唯一剩下的提速杠杆 = 减少拍数。38 拍 = 3 等位 + 35 电机迭代。
  要判断这 35 拍能不能减，先回答：拍数是不是 ∝ 移动距离？

判别实验：
  - 若 tick 随 |tgt-350| 单调增（≈线性）=> 每步耗 1 拍，拍数 ∝ 步数
    => 提速只能靠"每拍多步"(改斜坡节奏) 或 "每步走更远"(改 mult 倍率)
  - 若 tick 恒定/近似恒定            => 拍数由固定状态序列决定，仿真内已触顶

用法: python t_span_scan.py [K]
"""
import os
import sys

import t_abc as A


def P(*a):
    print(*a)
    sys.stdout.flush()


TARGETS = [350, 300, 250, 200, 150, 100, 50, 0]


def run_one(fw, tgt, K='0.3', maxt='400'):
    r = A.subprocess.run([A.PY, A.ENC, fw, maxt, str(tgt), K],
                         capture_output=True, text=True, encoding='utf-8',
                         errors='replace', timeout=900)
    txt = r.stdout + r.stderr
    m = A.RESULT_RE.search(txt)
    if not m:
        return None, txt[-200:]
    g = m.groups()
    d = {'tick': int(g[1]), 'mode': int(g[2]), 'steps': int(g[3]),
         'sidx': int(g[4]), 'b8': int(g[5]), 'ramp': int(g[7])}
    m2 = A.RESULT2_RE.search(txt)
    if m2:
        d['wait'] = int(m2.group(3))
    return d, ''


def main():
    K = sys.argv[1] if len(sys.argv) > 1 else '0.3'
    # ★ 独立临时目录, 避免与 t_abc.py 的 _abc_tmp 竞态
    A.TMP = os.path.join(os.path.dirname(os.path.abspath(__file__)), '_span_tmp')
    vs = A.build_variants()
    rows = {}
    for name in ('orig', 'v5'):
        if name not in vs:
            continue
        P('=== %s  (K=%s) ===' % (name, K))
        P('  tgt   tick  ramp  sidx  mode  b8    等位')
        rows[name] = {}
        for tgt in TARGETS:
            d, err = run_one(vs[name], tgt, K)
            if d is None:
                P('  %-5d FAIL %s' % (tgt, err.replace('\n', ' ')))
                continue
            rows[name][tgt] = d
            P('  %-5d %-5d %-5d %-5d %-4d %-5d %s'
              % (tgt, d['tick'], d['ramp'], d['sidx'], d['mode'],
                 d['b8'], d.get('wait', '?')))

    # 差分分析：拍数与跨度的关系
    P('')
    P('=== 判定 ===')
    for name in rows:
        ts = rows[name]
        if 350 in ts and 0 in ts:
            P('%s: tgt350 tick=%d, tgt0 tick=%d, 差=%d'
              % (name, ts[350]['tick'], ts[0]['tick'],
                 ts[350]['tick'] - ts[0]['tick']))
        # 线性度：tick vs |350-tgt|
        pts = [(abs(350 - t), ts[t]['tick']) for t in ts]
        pts.sort()
        if len(pts) >= 3:
            P('  (|距离|, tick) 采样: ' + ', '.join('(%d,%d)' % p for p in pts))
            # 粗略斜率：最远点与最近点
            d0, t0 = pts[0]
            d1, t1 = pts[-1]
            if d1 != d0:
                P('  斜率 ≈ %.3f 拍/单位距离  => %s'
                  % ((t1 - t0) / (d1 - d0),
                     '拍数 ∝ 步数(每步 1 拍)' if (t1 - t0) > 3 else '拍数近似恒定(固定序列)'))


if __name__ == '__main__':
    main()
