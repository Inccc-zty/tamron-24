#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""t_gate.py — 闸门收益对照实验（只生成实验固件并跑仿真，不碰任何交付文件）

三个闸门（A1 报告 §3）：
  A  命令后沉淀   [+0x3C] = 0x32 (50)   三处: 0x08049604 / 0x08049644 / 0x080496E2
  B  趟间节流     [+0x44] = [+0x10]     由上层写入 [+0x10]（驱动侧可调）
  C  执行器沉淀   cmp r7,#3             0x080497C4（v2 补丁已改 #1）

用法:
  python t_gate.py            # 跑全部预设组合
  python t_gate.py 10         # 只测 A=10
"""
import os
import re
import subprocess
import sys

BASE_FW = 'fw_F051_ver03.bin'
WORK = '_gate_tmp'
PY = sys.executable

# 三处 movs r0,#0x32 ; str r0,[r7,#0x3c] 的文件偏移
SETTLE_SITES = [0x08049604 - 0x08000000,
                0x08049644 - 0x08000000,
                0x080496E2 - 0x08000000]


def build_settle(value, src=BASE_FW, dst=None):
    """把三处沉淀常量同时改成 value (必须同时改, 否则 state4/0xA 不一致)"""
    data = bytearray(open(src, 'rb').read())
    tag = 'A%02d' % value
    for off in SETTLE_SITES:
        assert data[off:off + 2] == b'\x32\x20', \
            '偏移 0x%05X 不是 32 20，而是 %s' % (off, data[off:off + 2].hex())
        data[off:off + 2] = bytes([value, 0x20])
    if dst is None:
        dst = os.path.join(WORK, 'exp_%s.bin' % tag)
    open(dst, 'wb').write(bytes(data))
    return dst, tag


def run_sim(fw, maxk=400, throttle=10):
    """跑状态机驱动，返回 (总拍数, 最终状态, pack次数, 状态序列)"""
    out = subprocess.run([PY, 't_smdrive.py', fw, str(maxk), str(throttle)],
                         capture_output=True, text=True, encoding='utf-8',
                         errors='replace')
    txt = out.stdout + out.stderr
    m = re.search(r'RESULT total=(\d+) final_state=(-?\d+) pack=(\d+) seq=([\d,]*)', txt)
    if not m:
        return None, None, None, txt[-300:]
    return (int(m.group(1)), int(m.group(2)), int(m.group(3)),
            [int(x) for x in m.group(4).split(',') if x])


def main():
    os.makedirs(WORK, exist_ok=True)
    values = [int(sys.argv[1])] if len(sys.argv) > 1 else [50, 30, 20, 10, 5, 3, 1]

    print('=' * 66)
    print('闸门 A: 命令后沉淀 [+0x3C]  原值 50，三处同时改')
    print('=' * 66)
    print('%-6s %6s %6s %6s   %s' % ('A值', '总拍', 'pack', '末态', '状态序列'))
    rows = []
    for v in values:
        fw, tag = build_settle(v)
        total, st, pack, seq = run_sim(fw)
        if total is None:
            print('%-6s  失败: %s' % (tag, seq))
            continue
        rows.append((v, total))
        print('%-6d %6d %6d %6d   %s'
              % (v, total, pack, st, ','.join('%X' % s for s in seq)))

    if len(rows) >= 2:
        base = rows[0][1]
        print()
        print('相对原版 50 的加速比:')
        for v, t in rows:
            print('  A=%-3d  %3d 拍  →  %.2fx  (省 %d 拍)'
                  % (v, t, base / t if t else 0, base - t))

    # ---------------- 闸门 B: 趟间节流 [+0x10] ----------------
    print()
    print('=' * 66)
    print('闸门 B: 趟间节流 [+0x10]  只在 A 变小后才可能成为瓶颈')
    print('=' * 66)
    print('%-6s %-8s %6s   %s' % ('A值', 'B值', '总拍', '备注'))
    combos = [(50, 10), (50, 3), (50, 1),
              (10, 10), (10, 5), (10, 3), (10, 1),
              (5, 10), (5, 5), (5, 3), (5, 1),
              (3, 3), (3, 2), (3, 1), (1, 1)]
    seen = {}
    for av, bv in combos:
        fw, tag = build_settle(av)
        total, st, pack, seq = run_sim(fw, throttle=bv)
        if total is None:
            print('A=%-3d B=%-3d  失败' % (av, bv))
            continue
        note = ''
        key = (av, bv)
        if (av, bv - 1) in seen and seen[(av, bv - 1)] == total:
            note = 'B 完全不生效（被 A 覆盖）'
        elif (av, bv - 1) in seen:
            note = '省 %d 拍' % (seen[(av, bv - 1)] - total)
        seen[key] = total
        print('%-6d %-8d %6d   %s' % (av, bv, total, note))


if __name__ == '__main__':
    main()
