#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""t_extmodel.py — 给外设 0x40013000 建「应答模型」，冲击零伪造点火

【外设语义（已反汇编确认）】
  0x08031096(base, mask):
      ldrh r0, [base + 8]        ← 读外设 +0x08 的 16 位状态寄存器
      tst r0, mask               ← mask=2 即 bit1
      return (r0 & mask) ? 1 : 0

  0x08031538(ch, timeout):       「等设备应答」
      for r6 in 0..timeout:
          base = [表 + ch*0x24 + 0x1C]     ← 0x40013000 / 0x40003800 / 0x40003C00
          if 0x08031096(base, 2) != 0: return 0    ← bit1 置位 = 有应答
          4 次 nop 空转
      return -1

  0x080310B6: 发送字节 0x71 到 0x40013000（'q'）

⇒ 模型：把 [0x40013000 + 8] 的 bit1 置 1，就等于「设备已应答」。

【设备表】
  通道 0 → 0x40013000   通道 1 → 0x40003800   通道 2 → 0x40003C00
  [+0x12] 应答状态（须==2）  [+0x14] 计数  [+0x1C] 外设基址

【本脚本】
  1. 给 0x40013000+8 置 bit1（模拟设备应答）
  2. 调握手状态机，看 0x2000858A / 0x20008589 / PHASE
  3. 若 S89==2 → 点火 + 跑节拍看上层分派器

用法: python t_extmodel.py
"""
import struct

from proto_sim import ProtoSim
from unicorn import UC_HOOK_CODE

FW = 'fw_F051_ver03.bin'
EXT0 = 0x40013000
EXT1 = 0x40003800
EXT2 = 0x40003C00
DEVTBL = 0x2000734C
STRIDE = 0x24
CH = 0                     # 握手用哪个通道
POLLPTR = 0x200083D0
PERMIT = 0x20008573
HSM = 0x08048D52
CLS1_P6 = 0x08033777
PHASE = 0x20008577
S89 = 0x20008589
S8A = 0x2000858A
IRIS_START = 0x08034ED0
UPPER = 0x08039F0A
FIELD_BASE = 0x20001E80


def set_ext_status(sim, base, bit=1):
    """把外设 +0x08 的 bit 置位"""
    cur = sim.dev.get(base + 8, 0)
    sim.dev[base + 8] = cur | (1 << bit)
    try:
        sim.uc.mem_write(base + 8, struct.pack('<H', sim.dev[base + 8]))
    except Exception:
        pass


def main():
    # 遍历通道 0/1/2，找出哪个能让握手走通
    for CH in (0, 1, 2):
        print('\n' + '#' * 74)
        print('# 通道 %d' % CH)
        print('#' * 74)
        try_one(CH)


def try_one(CH):
    ps = ProtoSim(FW)
    assert ps.boot(), 'boot 失败'
    uc = ps.uc
    rd = ps.rd
    sim = ps.sim
    hit = {'iris': 0, 'up': 0}

    def on_code(u, addr, size, user):
        if addr == IRIS_START:
            hit['iris'] += 1
        elif addr == UPPER:
            hit['up'] += 1

    uc.hook_add(UC_HOOK_CODE, on_code, begin=IRIS_START, end=IRIS_START)
    uc.hook_add(UC_HOOK_CODE, on_code, begin=UPPER, end=UPPER)

    base = DEVTBL + CH * STRIDE
    ext = rd(base + 0x1C)
    print('=' * 74)
    print('配置（通道 %d）' % CH)
    print('=' * 74)
    print('  外设基址 = 0x%08X' % ext)
    set_ext_status(sim, ext, 1)
    print('  外设 [0x%08X + 8] = 0x%04X （bit1 = 已应答）'
          % (ext, sim.dev.get(ext + 8, 0)))
    ps.wr(base + 0x12, 2, 1)
    print('  设备表 [0x%08X + 0x12] = %d（应答状态）'
          % (base + 0x12, rd(base + 0x12, 1)))
    ps.wr(0x20008400, 0, 1)
    ps.wr(POLLPTR, 0x20008400, 4)
    print('  [0x200083D0] = 0x%08X' % rd(POLLPTR))

    # 预写厂商串到 field[2]（0x20001E80 + 2*32），过厂商自检 memcmp(&field[2], "MRON Co.,Ltd.", 14)
    VENDOR = b'MRON Co.,Ltd. '          # 14 字节，取自 ROM 0x0804DF20
    FIELD2 = FIELD_BASE + 2 * 32
    uc.mem_write(FIELD2, VENDOR)
    print('  field[2] @0x%08X = %r' % (FIELD2, VENDOR))

    print('\n%s' % ('=' * 74))
    print('1) 调握手状态机 0x08048D52(cmd=6)')
    print('=' * 74)
    ok, ret = ps.call(HSM, (6,), limit=300000)
    print('  ok=%s ret=%s' % (ok, ret))
    print('  S8A=%d S89=%d PERMIT=%d PHASE=%d'
          % (rd(S8A, 1), rd(S89, 1), rd(PERMIT, 1), rd(PHASE, 1)))
    raw = bytes(uc.mem_read(FIELD_BASE, 24))
    print('  字段区 index0: %s' % raw.hex(' '))
    print('  |%s|' % ''.join(chr(b) if 32 <= b < 127 else '.' for b in raw))

    print('\n%s' % ('=' * 74))
    print('2) 点火 类1[+0x08]')
    print('=' * 74)
    if rd(S89, 1) == 2:
        ok2, ret2 = ps.call(CLS1_P6, (0, 0), limit=8000)
        print('  ★ ok=%s ret=%s  PHASE=%d  iris_start=%d'
              % (ok2, ret2, rd(PHASE, 1), hit['iris']))
        print('\n3) 跑 300 tick：上层分派器')
        for t in range(300):
            ps.call(0x0802E154, (), limit=300)
            ps.call(0x0802E192, (), limit=300)
            ps.call(0x0802E380, (), limit=300)
        print('  上层分派器=%d 次  上层状态=%d  PHASE=%d'
              % (hit['up'], rd(0x20007E70 + 4, 1), rd(PHASE, 1)))
    else:
        print('  S89=%d ≠ 2' % rd(S89, 1))

    print('\nRESULT phase=%d s89=%d s8a=%d iris=%d up=%d'
          % (rd(PHASE, 1), rd(S89, 1), rd(S8A, 1), hit['iris'], hit['up']))


if __name__ == '__main__':
    main()
