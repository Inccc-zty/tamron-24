#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""t_ignite_s6.py — 验证「把状态置 6 后，纯协议虹膜帧能否点火」

前提（本调查坐实）：
  状态字节 0x20008580 是虹膜门 0x0802CBB0 的检查点（==6 才放行）；
  激活函数 vtable[2]=0x0802BE7C 写 6（已运行时闭合）。
本脚本：直接调用激活函数置 6 + 置 DEV=1，发 F020 虹膜帧，跑真实节拍，
看上层状态机/电机是否真正动作。

证据性质：runtime（仿真器执行，0 伪造）。
"""
import struct
from proto_sim import ProtoSim

FW = 'fw_F051_ver03.bin'
TARGET = 350
MAXT = 400
SAFE = 0x0802E41C
DEV_STATE = 0x20001DE0
APERTURE_TGT = 0x20001DD0 + 2
ECHO = 0x20008566
UPPER = 0x20007E70
PHASE = 0x20008577
SYSTICK, DISP2 = 0x0802E154, 0x0802E380
MOTOR_ST = 0x20007874 + 0x50


def build_f020_body(target, mode=3, absolute=True):
    p = bytearray(22)
    p[0] = 0x03
    p[1] = 0xEC
    p[3] = 0x00
    v = (target + 0x1000) & 0xFFFF
    p[4] = v & 0xFF
    p[5] = v >> 8
    p[6] = v & 0xFF
    p[7] = v >> 8
    p[8] = 0x00 if absolute else 0x80
    p[10] = 0x01
    p[12] = 0x01
    p[13] = mode & 0xFF
    p[15] = 0x10
    return bytes(p)


def main():
    ps = ProtoSim(FW)
    assert ps.boot()
    rd, wr, call = ps.rd, ps.wr, ps.call

    print('boot 后: DEV=%d 状态字节=%d 上层=%d 电机态=%d'
          % (rd(DEV_STATE), rd(0x20008580, 1), rd(UPPER + 4, 1), rd(MOTOR_ST, 1)))

    # 1) 调用激活函数置状态=6（替代缺失的握手）
    ok, ret = call(0x0802BE7C, (0, 0))
    print('call 激活函数 0x0802BE7C: ok=%s  状态字节->%d' % (ok, rd(0x20008580, 1)))

    # 2) 门1：DEV=1
    wr(DEV_STATE, 1)

    # 3) 注入 F020 虹膜帧
    body = build_f020_body(TARGET, mode=3)
    out = ps.inject(1, list(body))
    tgt = struct.unpack('<h', ps.uc.mem_read(APERTURE_TGT, 2))[0]
    echo = rd(ECHO, 2)
    print('注入后: 槽state=%d err=%d  光圈目标=%d %s  回显=0x%04X'
          % (out['slot_after']['state'], out['slot_after']['err'], tgt,
             'PASS' if tgt == TARGET else 'FAIL', echo))

    # 4) 跑真实节拍：SYSTICK + class2 派发（执行 event2→虹膜门 0x0802CBB0）
    print('\n=== 跑 %d tick SYSTICK+DISP2 ===' % MAXT)
    up0 = rd(UPPER + 4, 1)
    ms0 = rd(MOTOR_ST, 1)
    last = up0
    moved = False
    for t in range(MAXT):
        call(SYSTICK, (), limit=300)
        call(DISP2, (), limit=600)
        up = rd(UPPER + 4, 1)
        ms = rd(MOTOR_ST, 1)
        if up != last:
            print('  tick%d 上层态 %d -> %d  电机态=%d' % (t, last, up, ms))
            last = up
            moved = True
        if t == 0 or t == MAXT - 1:
            print('  [tick%d] 上层=%d 电机态=%d 位置=%d' % (t, up, ms, rd(0x200073DC, 4)))

    up1 = rd(UPPER + 4, 1)
    ms1 = rd(MOTOR_ST, 1)
    print('\n结论: 上层态 %s, 电机态 %s, 位置=%d'
          % ('前进 %d->%d' % (up0, up1) if up0 != up1 else '%d(未变)' % up1,
             '前进 %d->%d' % (ms0, ms1) if ms0 != ms1 else '%d(未变)' % ms1,
             rd(0x200073DC, 4)))
    if up0 != up1 or ms0 != ms1:
        print('>>> 点火成功：状态=6 后，纯协议 F020 帧驱动了虹膜动作链。')
    else:
        print('>>> 上层/电机仍静止：还需其它前置（见未知项）。')


if __name__ == '__main__':
    main()
