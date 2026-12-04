#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""t_abc.py — 六固件 × 目标档位 A/B/C 量化 (真实闭环)

在 t_enc.py 建立的「编码器反馈 + 固件自跑斜坡」闭环上,
对比各提速补丁的真实表现。

变体:
  orig   原版
  v5     9 个上层时间门 17/11->1 + 3 处电机沉淀 50->10 (不动运动学)
  v6     强制模式位=1 (0x08039A2C: movs r0,#0 -> #1)  改控制策略
  v7c20  慢模式步数限幅 35->20 (0x0803A6BE)
  v7c12  慢模式步数限幅 35->12
  v7c8   慢模式步数限幅 35->8
  v8     v5 的 12 字节 + 1 字节 (0x08034284: cmp r0,#4 -> #1, 驱动 IC 忙等内层)

用法: python t_abc.py [K] [max_tick]
"""
import os
import re
import sys


def P(*a):
    print(*a)
    sys.stdout.flush()
import struct
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
PY = os.path.join(os.path.dirname(HERE), '..', '..', '..')
PY = '<PYTHON_ENV>'
SRC = os.path.join(HERE, 'fw_F051_ver03.bin')
TMP = os.path.join(HERE, '_abc_tmp')
ENC = os.path.join(HERE, 't_enc.py')

# (名称, 补丁函数)
GATES = [0x3A01E, 0x3A060, 0x3A104, 0x3A14A, 0x3A186,
         0x3A1F8, 0x3A23C, 0x3A278, 0x3A2E0]
SETTLE = [0x49604, 0x49644, 0x496E2]
CAP_OFF = 0x3A6BE
MODE_OFF = 0x39A2C
# v8: 驱动 IC 忙等内层上限, 16-bit cmp r0,#4 (04 28) -> cmp r0,#1 (01 28)
# 与 v5 的 9 个门同类(cmp 立即数), 但改的是 16-bit 短指令, 只动 1 字节
GATE8_OFF = 0x34284


def crc32(b):
    import binascii
    return '%08X' % (binascii.crc32(b) & 0xFFFFFFFF)


def build_variants():
    os.makedirs(TMP, exist_ok=True)
    src = open(SRC, 'rb').read()
    out = {}

    def emit(name, patch):
        d = bytearray(src)
        patch(d)
        p = os.path.join(TMP, name + '.bin')
        open(p, 'wb').write(d)
        out[name] = p

    emit('orig', lambda d: None)

    def p_v5(d):
        for off in GATES:
            assert d[off] == 0xB9 and d[off + 1] == 0xF1 and d[off + 3] == 0x0F, \
                '门字节不符 @%05X' % off
            d[off + 2] = 1
        for off in SETTLE:
            assert d[off] == 0x32 and d[off + 1] == 0x20, '沉淀字节不符 @%05X' % off
            d[off] = 10
    emit('v5', p_v5)

    def p_v8(d):
        p_v5(d)                       # 先叠 v5 的 12 字节
        assert d[GATE8_OFF] == 0x04 and d[GATE8_OFF + 1] == 0x28, \
            'v8 门字节不符 @%05X' % GATE8_OFF
        d[GATE8_OFF] = 0x01
    emit('v8', p_v8)

    def p_v6(d):
        assert d[MODE_OFF] == 0x00 and d[MODE_OFF + 1] == 0x20, '模式位字节不符'
        d[MODE_OFF] = 0x01
    emit('v6', p_v6)

    for cap in (20, 12, 8):
        def p(d, cap=cap):
            assert d[CAP_OFF] == 0x23 and d[CAP_OFF + 1] == 0x21, '限幅字节不符'
            d[CAP_OFF] = cap
        emit('v7c%d' % cap, p)
    return out


RESULT_RE = re.compile(
    r'RESULT final=(\d+) tick=(\d+) mode=(\d+) steps=(\d+) sidx=(\d+) '
    r'b8=(-?\d+) arr=(\d+) ramp=(\d+) pwm=(\d+)')
RESULT2_RE = re.compile(r'RESULT2 pos=(-?\d+) mp=(-?\d+) wait=(\d+) '
                        r'b8peak=(-?\d+) tgt=(-?\d+)')


def run(fw, tgt, K, maxt):
    r = subprocess.run([PY, ENC, fw, str(maxt), str(tgt), str(K)],
                       capture_output=True, text=True, encoding='utf-8',
                       errors='replace', timeout=900)
    txt = r.stdout + r.stderr
    m = RESULT_RE.search(txt)
    if not m:
        return None, txt[-400:]
    g = m.groups()
    ng = re.search(r'通过 (\d+)/8', txt)
    sq = re.search(r'seq=([\d,A-F]*)', txt)
    pk = re.search(r'峰值 sidx=(\d+)', txt)
    res = {
        'final': int(g[0]), 'tick': int(g[1]), 'mode': int(g[2]),
        'steps': int(g[3]), 'sidx': int(g[4]), 'b8': int(g[5]),
        'arr': int(g[6]), 'ramp': int(g[7]), 'pwm': int(g[8]),
        'gpass': int(ng.group(1)) if ng else 0,
        'seq': sq.group(1) if sq else '',
        'peak': int(pk.group(1)) if pk else 0,
    }
    m2 = RESULT2_RE.search(txt)
    if m2:
        g2 = m2.groups()
        res.update({'pos': int(g2[0]), 'mp': int(g2[1]), 'wait': int(g2[2]),
                    'b8peak': int(g2[3]), 'tgt': int(g2[4])})
    return res, txt


def main():
    K = sys.argv[1] if len(sys.argv) > 1 else '0.3'
    MAXT = sys.argv[2] if len(sys.argv) > 2 else '400'
    vs = build_variants()
    order = ['orig', 'v7c20', 'v7c12', 'v7c8', 'v5', 'v8', 'v6']
    P('K=%s  max_tick=%s' % (K, MAXT))
    P('变体: ' + ', '.join('%s(CRC %s)' % (n, crc32(open(p, 'rb').read()))
                              for n, p in vs.items()))
    print()

    for tgt in (350, 0):
        P('=' * 78)
        P('### 目标 = %d  (%s)' % (tgt, '中间档→慢模式' if tgt else '两端→快模式'))
        P('=' * 78)
        P('%-8s %6s %7s %6s %7s %8s %8s %7s %6s %5s %s'
          % ('变体', 'tick', '等位tick', 'ramp', 'sidx峰', 'b8峰',
             '电机位', '指令位', 'G通过', '末态', 'mode'))
        rows = {}
        for n in order:
            res, txt = run(vs[n], tgt, K, MAXT)
            if res is None:
                P('%-8s 失败: %s' % (n, txt))
                continue
            rows[n] = res
            # 取 sidx 峰值
            pk = re.search(r'峰值 sidx=(\d+)', txt)
            peak = pk.group(1) if pk else '?'
            P('%-8s %6d %7d %6d %7s %8d %8d %7d %5d/8 %6d %5d'
                  % (n, res['tick'], res.get('wait', -1), res['ramp'], peak,
                     res.get('b8peak', 0), res.get('mp', 0), res.get('pos', 0),
                     res['gpass'], res['final'], res['mode']))
        if 'orig' in rows and len(rows) > 1:
            base = rows['orig']
            P()
            P('相对原版:')
            for n, r in rows.items():
                if n == 'orig':
                    continue
                dt = base['tick'] - r['tick']
                P('  %-8s tick %d→%d (%s)  等位 %d→%d  电机位 %d→%d  指令位 %d→%d  b8峰 %d→%d'
                      % (n, base['tick'], r['tick'],
                         ('%.2fx' % (base['tick'] / r['tick'])) if r['tick'] else '-',
                         base.get('wait', 0), r.get('wait', 0),
                         base.get('mp', 0), r.get('mp', 0),
                         base.get('pos', 0), r.get('pos', 0),
                         base.get('b8peak', 0), r.get('b8peak', 0)))
        P()

    import shutil
    shutil.rmtree(TMP, ignore_errors=True)
    P('(已清理临时目录)')


if __name__ == '__main__':
    main()
