#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""t_ignite_real.py — ★★ 终极闭环：让固件自己走完握手，PHASE 自然到 6

【目标】
  不再手工置 0x20008589/0x2000858A，而是：
    1. 用固件自己的「字段写入器」把厂商字符串写进字段区 index0 格第2字节
    2. 调握手状态机 0x08048D52(cmd=6)，让它自己跑完自检
    3. 验证 0x2000858A → 2 → 0x20008589 → 2 → PHASE=6 → iris_start

【关键地址】
  字段写入器指针 = [0x20001B34 + 0x20]
  字段基址 = 0x20001E80，每格 32 字节
  ROM 厂商串 = 0x0804DF20 = "MRON Co.,Ltd." (14 字节)
  握手状态机 = 0x08048D52（唯一调用者 0x080492DA = cmd 分派器 case6）
  cmd 分派器 = vtable[0][+0x2C] = 0x0804926D
  点火函数 = vtable[1][+0x08] = 0x08033777

【用法】python t_ignite_real.py
"""
import struct

from proto_sim import ProtoSim
from unicorn import UC_HOOK_CODE
from unicorn.arm_const import UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2

FW = 'fw_F051_ver03.bin'
FIELD_BASE = 0x20001E80
DEVOBJ = 0x20001B34
ROMSTR = 0x0804DF20
HSM = 0x08048D52
CMD_DISP = 0x0804926D
CLS1_P6 = 0x08033777
PHASE = 0x20008577
S89 = 0x20008589
S8A = 0x2000858A
IRIS_START = 0x08034ED0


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
    print('1) 找固件的「字段写入器」')
    print('=' * 74)
    wr_fn = rd(DEVOBJ + 0x20)
    print('  [0x%08X + 0x20] = 0x%08X  ← 字段写入函数指针' % (DEVOBJ, wr_fn))
    if not (0x08000000 <= wr_fn < 0x08060000):
        print('  ★ 不是代码指针，改用固件自己的 class0 派发路径')
        # 备用：直接用 0x08049018 的 case2（它内部就是 blx [sb+0x20]）
        wr_fn = 0

    print('\n%s' % ('=' * 74))
    print('2) 写入厂商字符串到字段 index0 格第2字节')
    print('=' * 74)
    rom = bytes(uc.mem_read(ROMSTR, 16))
    print('  ROM 0x%08X = %r' % (ROMSTR, rom[:16]))
    s = b'MRON Co.,Ltd.'
    uc.mem_write(FIELD_BASE + 2, s)
    print('  已写入 %r 到 0x%08X' % (s, FIELD_BASE + 2))
    raw = bytes(uc.mem_read(FIELD_BASE, 20))
    print('  字段区: %s |%s|' % (raw.hex(' '),
                                ''.join(chr(b) if 32 <= b < 127 else '.'
                                        for b in raw)))

    print('\n%s' % ('=' * 74))
    print('3) 调握手状态机 0x08048D52(cmd=6)')
    print('=' * 74)
    ok, ret = ps.call(HSM, (6,), limit=200000)
    print('  ok=%s ret=%s' % (ok, ret))
    print('  S8A=%d S89=%d PHASE=%d' % (rd(S8A, 1), rd(S89, 1), rd(PHASE, 1)))
    raw = bytes(uc.mem_read(FIELD_BASE, 20))
    print('  字段区: %s |%s|' % (raw.hex(' '),
                                ''.join(chr(b) if 32 <= b < 127 else '.'
                                        for b in raw)))

    print('\n%s' % ('=' * 74))
    print('4) 若 S89==2 → 调 点火函数 类1[+0x08]')
    print('=' * 74)
    if rd(S89, 1) == 2:
        ok2, ret2 = ps.call(CLS1_P6, (0, 0), limit=8000)
        print('  ok=%s ret=%s  PHASE=%d  iris_start命中=%d'
              % (ok2, ret2, rd(PHASE, 1), hit['iris']))
    else:
        print('  S89=%d ≠ 2' % rd(S89, 1))
        # 试另一条路：直接走 cmd 分派器 case6
        ok2, ret2 = ps.call(CMD_DISP, (6, 0, 0), limit=200000)
        print('  走 cmd分派器(cmd=6): ok=%s ret=%s  S8A=%d S89=%d PHASE=%d'
              % (ok2, ret2, rd(S8A, 1), rd(S89, 1), rd(PHASE, 1)))

    print('\nRESULT phase=%d s89=%d s8a=%d iris=%d'
          % (rd(PHASE, 1), rd(S89, 1), rd(S8A, 1), hit['iris']))


if __name__ == '__main__':
    main()
