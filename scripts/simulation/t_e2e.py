#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""t_e2e.py — 真实协议帧端到端：F020 / messageType 0x03（光圈命令）

【本脚本验证的是 2026-10-20 新解出的真路径，不是伪造】
  E口帧: F0 | len | class | seq | type=0x03 | body | sum16 | 55
  messageType 0x03 处理器 = 0x0803BED6（门控 [0x20001DE0]==1）：
      if (body[8] & 0x80)  tgt = (int16)(body[6..7]) - 0x1000
      else                 tgt = (int16)(body[4..5]) - 0x1000
      *(int16*)(0x20001DD0 + 2) = tgt
      bl 0x0802E01A(2, 0x18, flag)      ← 事件触发
      [0x20008566] = tgt + 0x1000       ← 回显
  注意：这里的 body 偏移是相对 **messageType 字节**（src+5），
       即 handler 的 body[i] = src[5+i]（比 Message.cpp 的 body 整体前移 1）。
       所以 body[4..5] 实际落在 src[9..10]。

用法: python t_e2e.py [fw.bin] [target] [max_tick]
"""
import struct
import sys

from unicorn import *
from unicorn.arm_const import *

from proto_sim import ProtoSim, SLOT_BASE

FW = sys.argv[1] if len(sys.argv) > 1 else 'fw_F051_ver03.bin'
TARGET = int(sys.argv[2]) if len(sys.argv) > 2 else 350
MAXT = int(sys.argv[3]) if len(sys.argv) > 3 else 300

SAFE = 0x0802E41C
DEV_STATE = 0x20001DE0
APERTURE_TGT = 0x20001DD0 + 2      # messageType 0x03 写入的光圈目标（int16）
ECHO = 0x20008566                  # 回显值 = 目标 + 0x1000
UPPER, PHASE, SM3 = 0x20007E70, 0x20008577, 0x200083EC
ST, POS, LENS = 0x20007874, 0x200073DC, 0x20007A14
SYSTICK, DISP2, SM3FN, CMDSM = 0x0802E154, 0x0802E380, 0x0803383A, 0x0804959A
DISP2_CLASS2 = 0x0802E380


def build_f020_body(target, mode=3, absolute=True):
    """构造 messageType 0x03 的 payload（相对 type 字节，即 src[5] 起）

    handler 视角：body[0]=type(0x03), body[1..2], body[3]=标志,
                  body[4..5]=目标(绝对值), body[6..7]=目标(增量),
                  body[8] bit7 = 0 用 [4..5] / 1 用 [6..7],
                  body[0xB],[0xC]=参数, body[0xE..0xF]=mode
    返回不含 type 的 payload（proto_sim 会把它放在 src[5]，正好是 type 位置）
    """
    p = bytearray(22)
    p[0] = 0x03                        # messageType（src[5]）
    p[1] = 0xEC                        # body[1]
    p[2] = 0x00
    p[3] = 0x00                        # body[3] 标志位
    v = (target + 0x1000) & 0xFFFF
    p[4] = v & 0xFF                    # body[4..5] = 绝对目标
    p[5] = v >> 8
    v2 = (target + 0x1000) & 0xFFFF
    p[6] = v2 & 0xFF                   # body[6..7] = 增量目标
    p[7] = v2 >> 8
    p[8] = 0x00 if absolute else 0x80  # body[8] bit7 选哪个
    p[9] = 0x00
    p[10] = 0x01
    p[11] = 0x00
    p[12] = 0x01
    p[13] = mode & 0xFF                # body[0xE..0xF] = mode
    p[14] = 0x00
    p[15] = 0x10
    p[16] = 0x00
    return bytes(p)


def main():
    ps = ProtoSim(FW)
    assert ps.boot(), 'boot 失败'
    rd, wr, call = ps.rd, ps.wr, ps.call
    uc = ps.uc

    print('=' * 74)
    print('真实协议帧端到端   target=%d  fw=%s' % (TARGET, FW))
    print('=' * 74)
    print('boot 后: DEV=%d  PHASE=%d  上层=0x%02X  光圈目标=%d'
          % (rd(DEV_STATE), rd(PHASE, 1), rd(UPPER + 4, 1), rd(APERTURE_TGT, 2)))

    # ---------- 切到 DEV=1（messageType 0x03 的门控要求） ----------
    wr(DEV_STATE, 1)

    body = build_f020_body(TARGET, mode=3)
    frame = ps.make_frame(1, list(body))
    print()
    print('注入帧 (%d B): %s' % (len(frame), frame.hex(' ')))
    print('  type=0x%02X  body[4..5]=0x%04X (期望 0x%04X = %d+0x1000)'
          % (frame[5], struct.unpack_from('<H', frame, 9)[0],
             (TARGET + 0x1000) & 0xFFFF, TARGET))

    out = ps.inject(1, list(body))
    tgt = struct.unpack('<h', uc.mem_read(APERTURE_TGT, 2))[0]
    echo = rd(ECHO, 2)
    print()
    print('注入后: 槽state=%d err=%d' % (out['slot_after']['state'], out['slot_after']['err']))
    print('  ★光圈目标 [0x20001DD2] = %d (期望 %d)  %s'
          % (tgt, TARGET, 'PASS' if tgt == TARGET else 'FAIL'))
    print('  回显 [0x20008566] = 0x%04X (期望 0x%04X)'
          % (echo, (TARGET + 0x1000) & 0xFFFF))

    # ---------- 不伪造 PHASE，只跑真实节拍 ----------
    print()
    print('=== 不伪造 PHASE，只跑 SYSTICK + class2 派发 + 上层 ===')
    wr(SM3, 0)
    last = rd(UPPER + 4, 1)
    seq = [(0, last)]
    for t in range(MAXT):
        call(SYSTICK, (), limit=300)
        call(DISP2, (), limit=600)
        if rd(SM3) != 3:
            call(SM3FN + 1, (), limit=800)
        if rd(ST + 0x50, 1) == 0x0B:
            wr(ST + 0x38, 0, 1)
            wr(ST + 0x50, 0)
        if rd(ST + 0x50, 1) != 0:
            call(CMDSM, (), limit=2500)
            c3c = struct.unpack('<i', uc.mem_read(ST + 0x3C, 4))[0]
            if c3c > 0:
                wr(ST + 0x3C, c3c - 1)
        cur = rd(UPPER + 4, 1)
        if cur != last:
            seq.append((t, cur))
            print('  t=%-4d 上层 0x%02X -> 0x%02X' % (t, last, cur))
            last = cur
        if cur in (0x1D, 0xFF) and t > 5:
            break

    print()
    print('=' * 74)
    print('最终: 上层=0x%02X  PHASE=%d(未伪造)  光圈目标=%d  序列=%s'
          % (rd(UPPER + 4, 1), rd(PHASE, 1), rd(APERTURE_TGT, 2),
             ','.join('%X' % s for _, s in seq)))
    print('RESULT e2e tgt=%d final=0x%02X seqlen=%d phase=%d'
          % (tgt, rd(UPPER + 4, 1), len(seq), rd(PHASE, 1)))
    print('=' * 74)


if __name__ == '__main__':
    main()
