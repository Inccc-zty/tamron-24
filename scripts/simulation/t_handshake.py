#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""t_handshake.py — 追踪握手状态机 0x08048D52，找出「0x2000858A=2」的执行条件

【链条（静态已确认）】
  0x08048D52  握手状态机
      state==?  →  0x08048EB0:
          fp = [0x20001E80]                    (字段基址)
          memcmp(&fp[2], "MRON Co.,Ltd.", 14)   ← 0x0803E78A
          若返回 0（匹配）:
              bl 0x08048FFE
              0x2000858A = 2
              [sl] = 5                          ← 状态推进到 5
  0x08048FB8 (state 另一分支):
      0x20008589 = [0x2000858A]
      [sl] = 7
  ★ 类1[+0x08] = 0x08033777 前置: vtable[0][+0x2C](cmd=2) == 2
     即 0x20008589 == 2

【本脚本】
  1. hook 0x08048D52 / 0x08048EB0 / 0x08048FB8 / 0x08048FFE / 0x08033777
  2. boot + 跑 tick，记录状态机是否推进、走到哪个分支
  3. 报告 [sl] 状态变量地址（从 0x08048E90 附近的 sl 推出）

用法: python t_handshake.py
"""
import struct

from proto_sim import ProtoSim

FW = 'fw_F051_ver03.bin'
PHASE = 0x20008577
S89 = 0x20008589
S8A = 0x2000858A
FIELD_BASE = 0x20001E80
ROMSTR = 0x0804DF20

HSM = 0x08048D52           # 握手状态机入口
BR_MEMCMP = 0x08048EB0     # memcmp 分支
BR_COPY = 0x08048FA4       # 复制分支 (0x20008589 = [0x2000858A])
WRITE_8A = 0x08048ED0      # 写 0x2000858A=2
WRITE_89 = 0x08048FB8      # 写 0x20008589
P6 = 0x08033777            # 类1[+0x08]

SAFE = 0x0802E41C
SYSTICK, DISP0, DISP2 = 0x0802E154, 0x0802E192, 0x0802E380


def main():
    ps = ProtoSim(FW)
    assert ps.boot(), 'boot 失败'
    uc = ps.uc
    hits = []

    def on_code(u, addr, size, user):
        hits.append((addr, u.reg_read(UC_ARM_REG_R0), u.reg_read(UC_ARM_REG_R1)))
        if addr == SAFE:
            u.emu_stop()

    from unicorn import UC_HOOK_CODE
    from unicorn.arm_const import UC_ARM_REG_R0, UC_ARM_REG_R1
    for a in (HSM, BR_MEMCMP, BR_COPY, WRITE_8A, WRITE_89, P6, SAFE):
        uc.hook_add(UC_HOOK_CODE, on_code, begin=a, end=a)

    print('boot 后 PHASE=%d S89=%d S8A=%d' % (ps.rd(PHASE, 1), ps.rd(S89, 1),
                                              ps.rd(S8A, 1)))
    # 跑 300 tick
    for t in range(300):
        ps.call(SYSTICK, (), limit=300)
        ps.call(DISP0, (), limit=300)
        ps.call(DISP2, (), limit=300)
    print('300 tick 后: PHASE=%d S89=%d S8A=%d' % (ps.rd(PHASE, 1),
                                                   ps.rd(S89, 1),
                                                   ps.rd(S8A, 1)))
    from collections import Counter
    c = Counter(a for a, _, _ in hits)
    print('\n各 hook 点命中次数:')
    names = {HSM: '0x08048D52 握手状态机', BR_MEMCMP: '0x08048EB0 memcmp分支',
             BR_COPY: '0x08048FA4 复制分支', WRITE_8A: '0x08048ED0 写8A=2',
             WRITE_89: '0x08048FB8 写89', P6: '0x08033777 类1[+0x08]'}
    for a, n in c.most_common():
        print('  %-30s ×%d' % (names.get(a, '0x%08X' % a), n))

    # 若握手状态机从未被调，说明它挂在某个还没触发的路径上
    if c.get(HSM, 0) == 0:
        print('\n★ 握手状态机 0x08048D52 从未被调用 —— 它挂在未触发的路径上')
        print('  查它的调用者。')

    # 手动调用握手状态机，看它内部走哪条分支
    print('\n--- 手动调用 0x08048D52(0) ---')
    hits.clear()
    ok, ret = ps.call(HSM, (0,))
    print('  ok=%s ret=%s' % (ok, ret))
    print('  PHASE=%d S89=%d S8A=%d' % (ps.rd(PHASE, 1), ps.rd(S89, 1),
                                        ps.rd(S8A, 1)))
    for (a, r0, r1) in hits:
        print('    命中 0x%08X  r0=%d r1=%d  (%s)'
              % (a, r0, r1, names.get(a, '')))
    # 字段区现在什么样
    raw = bytes(uc.mem_read(FIELD_BASE, 32))
    print('  字段区: %s' % raw.hex(' '))
    print('  |%s|' % ''.join(chr(b) if 32 <= b < 127 else '.' for b in raw))


if __name__ == '__main__':
    main()
