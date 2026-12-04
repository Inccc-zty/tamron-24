#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""t_fieldcheck.py — 验证「PHASE=6 是镜头自检触发」这一假设

【假设】
  0x08048EBE: memcmp(&field[2] /*0x20001E82*/, "MRON CO.,Ltd.", 14) == 0
        → 0x2000858A = 2
        → 0x20008589 = 2
        → 类1[+0x08](0x08033777) 的前置 vtable[0][+0x2C](cmd=2) 读到 0x20008589==2 ✓
        → PHASE = 6 → iris_start(0x08034ED0) → SetEvent → 虹膜链启动
  若成立，则 PHASE=6 是「镜头内部自检通过」，不是机身命令触发。

【本脚本做三件事】
  1. dump boot 后字段区 0x20001E80 起的内容 + ROM 字符串
  2. 手动把正确字符串写入 0x20001E82，再调 类1[+0x08](0x08033777)，看 PHASE 是否变 6
  3. 扫出 0x20001E82 的写者（谁负责填这个字段）

用法: python t_fieldcheck.py
"""
import struct

from proto_sim import ProtoSim

FW = 'fw_F051_ver03.bin'
BASE = 0x08000000
FIELD_BASE = 0x20001E80
STATE89 = 0x20008589
STATE8A = 0x2000858A
PHASE = 0x20008577
ROMSTR = 0x0804DF20
CLS1_P6 = 0x08033777          # 类1[+0x08] = 写 PHASE=6
CLS0_CMD = 0x0804926D         # 类0[+0x2C] = switch(cmd)


def rd(ps, a, n=4):
    return ps.rd(a, n)


def main():
    ps = ProtoSim(FW)
    assert ps.boot(), 'boot 失败'
    uc = ps.uc

    print('=' * 74)
    print('1) boot 后字段区内容')
    print('=' * 74)
    for off in range(0, 0x40, 16):
        a = FIELD_BASE + off
        raw = bytes(uc.mem_read(a, 16))
        txt = ''.join(chr(b) if 32 <= b < 127 else '.' for b in raw)
        print('  0x%08X  %s  |%s|' % (a, raw.hex(' '), txt))

    print('\nROM 0x0804DF20 = %r' % bytes(uc.mem_read(ROMSTR, 16)))
    print('ROM 0x0804D22C (0x60 字节设备信息) =')
    raw = bytes(uc.mem_read(0x0804D22C, 0x60))
    for i in range(0, 0x60, 16):
        chunk = raw[i:i + 16]
        print('   +%02X  %s  |%s|' % (i, chunk.hex(' '),
                                       ''.join(chr(b) if 32 <= b < 127 else '.'
                                               for b in chunk)))

    print('\n%s' % ('=' * 74))
    print('2) 试验：写入正确字符串 → 调 类1[+0x08] → PHASE 是否变 6')
    print('=' * 74)
    print('  试验前: PHASE=%d  0x20008589=%d  0x2000858A=%d'
          % (rd(ps, PHASE, 1), rd(ps, STATE89, 1), rd(ps, STATE8A, 1)))

    # 先单独测 vtable[0][+0x2C](cmd=2) 的返回值
    ok, ret = ps.call(CLS0_CMD, (2, 0, 0))
    print('  vtable[0][+0x2C](cmd=2) 返回 %d (ok=%s)  ← 应等于 0x20008589' % (ret, ok))

    # 写入制造商字符串（必须与 ROM 完全一致："MRON Co.,Ltd."，小写 o）
    s = b'MRON Co.,Ltd.'
    uc.mem_write(FIELD_BASE + 2, s)
    print('  已写入 %r 到 0x%08X' % (s, FIELD_BASE + 2))

    ok, ret = ps.call(CLS0_CMD, (2, 0, 0))
    print('  再调 vtable[0][+0x2C](cmd=2) 返回 %d (ok=%s)' % (ret, ok))

    # 调 类1[+0x08]
    ok, ret = ps.call(CLS1_P6, (0, 0))
    print('  调 类1[+0x08](0x08033777): ok=%s ret=%d' % (ok, ret))
    print('  试验后: PHASE=%d  0x20008589=%d  0x2000858A=%d'
          % (rd(ps, PHASE, 1), rd(ps, STATE89, 1), rd(ps, STATE8A, 1)))

    print('\n%s' % ('=' * 74))
    print('3) 若 PHASE 仍是 4，则直接模拟握手中间步骤：0x2000858A=2')
    print('=' * 74)
    ps.wr(STATE8A, 2, 1)
    ok, ret = ps.call(CLS0_CMD, (2, 0, 0))
    print('  置 0x2000858A=2 后，vtable[0][+0x2C](cmd=2) 返回 %d' % ret)
    ok, ret = ps.call(CLS1_P6, (0, 0))
    print('  再调 类1[+0x08]: ok=%s ret=%d  PHASE=%d'
          % (ok, ret, rd(ps, PHASE, 1)))

    print('\nRESULT phase=%d state89=%d state8a=%d'
          % (rd(ps, PHASE, 1), rd(ps, STATE89, 1), rd(ps, STATE8A, 1)))


if __name__ == '__main__':
    main()
