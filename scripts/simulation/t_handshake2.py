#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""t_handshake2.py — 验证握手自举链（cmd=6 → 状态机 → cmd=2 → PHASE=6）

【链条（静态全链已确认）】
  A. vtable[0][+0x2C] = 0x0804926D 是 switch(cmd) 分派器
     cmd=2 (0x080492A4): 返回 [0x20008589]
     cmd=6 (0x080492D8): 调 0x08048D52(r5)  ← 握手状态机
  B. 握手状态机 0x08048D52 内部：
     某分支 memcmp(&field[2], "MRON Co.,Ltd.", 14)==0 → 0x2000858A=2
     另一分支 0x20008589 = [0x2000858A]
  C. 类1[+0x08] = 0x08033777 前置：vtable[0][+0x2C](cmd=2) 必须 == 2
     → 满足后：iris_start(0x08034ED0) → PHASE=6

【本脚本】
  1. 调 vtable[0][+0x2C](cmd=6) 触发握手状态机（大 limit，因为内部有 0x3E8 延时循环）
  2. 检查 0x2000858A / 0x20008589
  3. 再调 类1[+0x08] 看 PHASE 是否变 6

用法: python t_handshake2.py
"""
import struct

from proto_sim import ProtoSim

FW = 'fw_F051_ver03.bin'
PHASE = 0x20008577
S89 = 0x20008589
S8A = 0x2000858A
FIELD_BASE = 0x20001E80

CLS0_CMD = 0x0804926D         # vtable[0][+0x2C] = switch(cmd)
CLS1_P6 = 0x08033777          # vtable[1][+0x08] = 写 PHASE=6
HSM = 0x08048D52              # 握手状态机


def main():
    ps = ProtoSim(FW)
    assert ps.boot(), 'boot 失败'
    uc = ps.uc

    print('=' * 74)
    print('1) 先直接调握手状态机 0x08048D52（不同 cmd）')
    print('=' * 74)
    print('  初始: PHASE=%d S89=%d S8A=%d'
          % (ps.rd(PHASE, 1), ps.rd(S89, 1), ps.rd(S8A, 1)))

    # 握手状态机参数 r0=cmd。先试 cmd=6（分派器 case6 传的就是 r5=cmd）
    for cmd in (6,):
        ps.wr(S8A, 0, 1)
        ps.wr(S89, 0, 1)
        ok, ret = ps.call(HSM, (cmd,), limit=6000)
        print('  HSM(cmd=%d): ok=%s ret=%s  → S8A=%d S89=%d PHASE=%d'
              % (cmd, ok, ret, ps.rd(S8A, 1), ps.rd(S89, 1), ps.rd(PHASE, 1)))
        raw = bytes(uc.mem_read(FIELD_BASE, 24))
        print('     字段区: %s |%s|'
              % (raw.hex(' '),
                 ''.join(chr(b) if 32 <= b < 127 else '.' for b in raw)))

    print('\n%s' % ('=' * 74))
    print('2) 走分派器：vtable[0][+0x2C](cmd=6)')
    print('=' * 74)
    ps.wr(S8A, 0, 1)
    ps.wr(S89, 0, 1)
    ok, ret = ps.call(CLS0_CMD, (6, 0, 0), limit=6000)
    print('  ok=%s ret=%s → S8A=%d S89=%d PHASE=%d'
          % (ok, ret, ps.rd(S8A, 1), ps.rd(S89, 1), ps.rd(PHASE, 1)))
    raw = bytes(uc.mem_read(FIELD_BASE, 24))
    print('  字段区: %s |%s|' % (raw.hex(' '),
                                ''.join(chr(b) if 32 <= b < 127 else '.'
                                        for b in raw)))

    print('\n%s' % ('=' * 74))
    print('3) 若 S89==2，调 类1[+0x08] 看 PHASE')
    print('=' * 74)
    if ps.rd(S89, 1) == 2:
        ok, ret = ps.call(CLS1_P6, (0, 0), limit=3000)
        print('  类1[+0x08]: ok=%s ret=%s → PHASE=%d'
              % (ok, ret, ps.rd(PHASE, 1)))
    else:
        print('  S89=%d ≠ 2，链未通。检查字段内容是否匹配 "MRON Co.,Ltd."'
              % ps.rd(S89, 1))
        # 手动把字符串放好再试
        uc.mem_write(FIELD_BASE + 2, b'MRON Co.,Ltd.')
        print('  手动写入 "MRON Co.,Ltd." 后再调 HSM(cmd=6)')
        ok, ret = ps.call(HSM, (6,), limit=6000)
        print('  → S8A=%d S89=%d PHASE=%d'
              % (ps.rd(S8A, 1), ps.rd(S89, 1), ps.rd(PHASE, 1)))

    print('\nRESULT phase=%d s89=%d s8a=%d'
          % (ps.rd(PHASE, 1), ps.rd(S89, 1), ps.rd(S8A, 1)))


if __name__ == '__main__':
    main()
