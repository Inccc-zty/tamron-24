#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""t_ignite_real2.py — ★★★ 终极点火：让握手状态机自己走完，PHASE 自然到 6

【完整链条（本轮已全部反汇编确认）】
  握手状态机 0x08048D52:
    cmd=3 → cmd=0 → 循环1(10×1000×4 空转) → cmd=0xE → …
    cmd=0xE → vtable[0][+0x2C] case0 → 0x08049018(4, 0xE, 0xE)
             → 字段写入器 0x08046A6D(&字段格14, 32)
                  if [0x20008573] != 0 : return -1        （拒绝写）
                  if [0x20008573] == 0 : 走 0x08046A90
                       轮询 [0x200083D0] 指向的字节，
                       每轮 1000×4=4000 次空转，最多 400 轮
    再 cmd=0xF → …

  ⇒ **0x200083D0 必须指向一个非 0 字节**，否则轮询跑满 160 万次空转后超时。

【本脚本】
  1. 给 0x200083D0 指向一个非 0 字节（模拟"设备已应答"）
  2. 调握手状态机 0x08048D52(cmd=6)
  3. 验证 0x2000858A → 2 → 0x20008589 → 2
  4. 调 类1[+0x08] → PHASE=6 + iris_start

用法: python t_ignite_real2.py
"""
import struct

from proto_sim import ProtoSim
from unicorn import UC_HOOK_CODE

FW = 'fw_F051_ver03.bin'
FIELD_BASE = 0x20001E80
POLLPTR = 0x200083D0          # 指向状态字节的指针
PERMIT = 0x20008573           # 字段写许可（非0 = 拒绝写）
HSM = 0x08048D52
CLS1_P6 = 0x08033777
PHASE = 0x20008577
S89 = 0x20008589
S8A = 0x2000858A
IRIS_START = 0x08034ED0
ROMSTR = 0x0804DF20


def main():
    ps = ProtoSim(FW)
    assert ps.boot(), 'boot 失败'
    uc = ps.uc
    rd = ps.rd
    hit = {'iris': 0}

    def on_code(u, addr, size, user):
        if addr == IRIS_START:
            hit['iris'] += 1

    uc.hook_add(UC_HOOK_CODE, on_code, begin=IRIS_START, end=IRIS_START)

    print('=' * 74)
    print('初始: PHASE=%d S89=%d S8A=%d [0x200083D0]=0x%08X [0x20008573]=%d'
          % (rd(PHASE, 1), rd(S89, 1), rd(S8A, 1), rd(POLLPTR), rd(PERMIT, 1)))

    print('\n%s' % ('=' * 74))
    print('1) 构造「设备已应答」：给 0x200083D0 指向一个非 0 字节')
    print('=' * 74)
    FLAG = 0x20008400           # 借用一个空闲 RAM 字节当标志
    ps.wr(FLAG, 1, 1)
    ps.wr(POLLPTR, FLAG, 4)
    print('  [0x200083D0] = 0x%08X → 该字节值 = %d' % (rd(POLLPTR), rd(FLAG, 1)))
    print('  [0x20008573] = %d（保持 0 = 允许写字段）' % rd(PERMIT, 1))

    print('\n%s' % ('=' * 74))
    print('2) 调握手状态机 0x08048D52(cmd=6)')
    print('=' * 74)
    ok, ret = ps.call(HSM, (6,), limit=200000)
    print('  ok=%s ret=%s' % (ok, ret))
    print('  S8A=%d S89=%d PHASE=%d' % (rd(S8A, 1), rd(S89, 1), rd(PHASE, 1)))
    raw = bytes(uc.mem_read(FIELD_BASE, 32))
    print('  字段区 index0: %s |%s|'
          % (raw.hex(' '),
             ''.join(chr(b) if 32 <= b < 127 else '.' for b in raw)))

    print('\n%s' % ('=' * 74))
    print('3) 若 S89==2 → 调 类1[+0x08] 点火')
    print('=' * 74)
    if rd(S89, 1) == 2:
        ok2, ret2 = ps.call(CLS1_P6, (0, 0), limit=8000)
        print('  ★ ok=%s ret=%s  PHASE=%d  iris_start命中=%d'
              % (ok2, ret2, rd(PHASE, 1), hit['iris']))
        # 再跑真实节拍，看上层状态机是否被激活
        print('\n4) 跑 200 tick，看上层分派器 0x08039F0A 是否被调用')
        up = {'n': 0}

        def on_up(u, addr, size, user):
            if addr == 0x08039F0A:
                up['n'] += 1

        uc.hook_add(UC_HOOK_CODE, on_up, begin=0x08039F0A, end=0x08039F0A)
        for t in range(200):
            ps.call(0x0802E154, (), limit=300)
            ps.call(0x0802E192, (), limit=300)
            ps.call(0x0802E380, (), limit=300)
        print('  上层分派器调用次数 = %d （此前一直是 0）' % up['n'])
        print('  上层状态 = %d' % rd(0x20007E70 + 4, 1))
    else:
        print('  S89=%d ≠ 2，链未通' % rd(S89, 1))

    print('\nRESULT phase=%d s89=%d s8a=%d iris=%d'
          % (rd(PHASE, 1), rd(S89, 1), rd(S8A, 1), hit['iris']))


if __name__ == '__main__':
    main()
