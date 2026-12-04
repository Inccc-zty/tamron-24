#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""t_ignite8.py — 补上「电机到位」硬件模型, 让上层光圈状态机走出 state 0x0A

【本轮认知】
  上层 state 0x0A 的唯一出口:  ldrb r0,[0x200073DC+0x12]; cmp #1
  全固件扫过所有 str* #0x12] 指令: 三处置位点 (0x08039FD0 / 0x0803A0A2 / 0x0803A0D2
  / 0x0803A1C6 / 0x0803A2AE) **全部是清 0**, 没有任何一处置 1。
  => 这个标志由**驱动 IC 中断**置位, 属于纯硬件行为, 固件代码里不出现。
  => 仿真器必须扮演驱动 IC: 电机走到目标位置时置 1。

  另外 0x0803A1B2 等的是 == 2, 0x0803A29A 等的是 == 1 ——
  同一字节在不同阶段被赋不同值, 语义是「上一步动作的结束原因」。

【最小电机模型】(不是物理模型, 只是"会动、会到位"的契约)
  目标位置 ← 执行器写下的 [0x20008098+0x0A]  (半字)
  当前位置 ← [0x200073DC]
  每 tick 步进 1, 到位后置 [0x200073DC+0x12] = 1

用法: python t_ignite8.py [fw.bin] [max_tick]
"""
import struct
import sys
import lens_sim as L
from unicorn import *
from unicorn.arm_const import *

FW = sys.argv[1] if len(sys.argv) > 1 else 'fw_F051_ver03.bin'
MAXT = int(sys.argv[2]) if len(sys.argv) > 2 else 800
STEP = int(sys.argv[3]) if len(sys.argv) > 3 else 1     # 每 tick 走几步

SAFE = 0x0802E41C
UPPER = 0x20007E70
PHASE = 0x20008577
SM3 = 0x200083EC
TICK = 0x200084F8
ST = 0x20007874         # 电机命令状态机控制块
POS = 0x200073DC        # 电机位置对象 (+0x00 当前步数, +0x12 到位标志)
LENS = 0x20007A14
CMD = 0x20008098        # 执行器下发的命令块, +0x0A = 目标位置(半字)
CMDBYTE = 0x200082D0 + 7

SYSTICK, DISP2, SM3FN, CMDSM = 0x0802E154, 0x0802E380, 0x0803383A, 0x0804959A

sim = L.LensSim(FW, verbose=False, inject_iris=False)
uc = sim.uc
REGSAVE = [UC_ARM_REG_R4, UC_ARM_REG_R5, UC_ARM_REG_R6, UC_ARM_REG_R7,
           UC_ARM_REG_R8, UC_ARM_REG_R9, UC_ARM_REG_R10, UC_ARM_REG_R11,
           UC_ARM_REG_R12, UC_ARM_REG_LR, UC_ARM_REG_XPSR]
STOP = [False]
CNT = {}
SPIN = {}


def rd(a, n=4):
    try:
        return int.from_bytes(uc.mem_read(a, n), 'little')
    except UcError:
        return -1


def wr(a, v, n=4):
    uc.mem_write(a, v.to_bytes(n, 'little'))


def motor_model():
    """扮演电机 + 驱动 IC: 朝目标步进, 到位置标志"""
    tgt = rd(CMD + 0x0A, 2)
    pos = rd(POS)
    if tgt in (0, 0xFFFF) or tgt < 0:
        return
    if pos != tgt:
        if pos < tgt:
            pos = min(pos + STEP, tgt)
        else:
            pos = max(pos - STEP, tgt)
        wr(POS, pos & 0xFFFFFFFF)
        if pos == tgt and rd(POS + 0x12, 1) == 0:
            wr(POS + 0x12, 1, 1)
    else:
        if rd(POS + 0x12, 1) == 0:
            wr(POS + 0x12, 1, 1)


def on_code(u, addr, size, user):
    if addr in CNT:
        CNT[addr] += 1
    if addr == 0x08049782:
        SPIN['cmd'] = SPIN.get('cmd', 0) + 1
        u.mem_write(CMDBYTE, b'\x00')
    elif addr == 0x0804979E:
        SPIN['tick3'] = SPIN.get('tick3', 0) + 1
        wr(TICK, (rd(TICK) + 1) & 0xFFFFFFFF)
    elif addr == 0x080496A2:
        SPIN['pos_hi'] = SPIN.get('pos_hi', 0) + 1
        wr(POS, rd(LENS + 0x26, 2))
    elif addr == 0x080496BC:
        SPIN['pos_lo'] = SPIN.get('pos_lo', 0) + 1
        wr(POS, rd(LENS + 0x24, 2))
    if addr == SAFE:
        STOP[0] = True
        u.emu_stop()


def step(n=1500):
    STOP[0] = False
    pc = uc.reg_read(UC_ARM_REG_PC)
    try:
        uc.emu_start(pc | 1, 0, 0, n)
    except UcError as e:
        if e.errno not in (UC_ERR_READ_UNMAPPED, UC_ERR_WRITE_UNMAPPED,
                           UC_ERR_FETCH_UNMAPPED):
            return False
    sim.cycles += n
    sim._refresh_devices()
    return True


def to_safe(lim=9000):
    for _ in range(lim):
        if uc.reg_read(UC_ARM_REG_PC) == SAFE:
            return True
        STOP[0] = False
        if not step(2000):
            break
        if STOP[0]:
            return True
    return False


def call(addr, args=(), limit=2500):
    keep = {r: uc.reg_read(r) for r in REGSAVE}
    sp = uc.reg_read(UC_ARM_REG_SP)
    for i, v in enumerate(args):
        uc.reg_write(UC_ARM_REG_R0 + i, v)
    ret, ok = -1, False
    uc.reg_write(UC_ARM_REG_LR, SAFE | 1)
    uc.reg_write(UC_ARM_REG_PC, addr | 1)
    for _ in range(limit):
        STOP[0] = False
        if not step(1000):
            break
        if STOP[0]:
            ret = uc.reg_read(UC_ARM_REG_R0)
            ok = True
            break
    uc.reg_write(UC_ARM_REG_SP, sp)
    for r, v in keep.items():
        uc.reg_write(r, v)
    return ok, ret


def main():
    for a in (SYSTICK, DISP2, SM3FN, CMDSM, 0x08039E02, 0x08039F0A,
              0x0804970A, 0x08049444, 0x0804CA96):
        CNT.setdefault(a, 0)
        uc.hook_add(UC_HOOK_CODE, on_code, begin=a, end=a)
    for a in (0x08049782, 0x0804979E, 0x080496A2, 0x080496BC):
        uc.hook_add(UC_HOOK_CODE, on_code, begin=a, end=a)
    uc.hook_add(UC_HOOK_CODE, on_code, begin=SAFE, end=SAFE)

    uc.reg_write(UC_ARM_REG_MSP, struct.unpack('<I', sim.fw[0:4])[0])
    uc.reg_write(UC_ARM_REG_PC, 0x08003450)
    uc.reg_write(UC_ARM_REG_XPSR, 0)
    assert to_safe(), 'boot 失败'
    uc.mem_write(0x20001DE0, struct.pack('<I', 1))
    obj = bytearray(0x20)
    struct.pack_into('<H', obj, 0x04, 0x1000)
    struct.pack_into('<H', obj, 0x06, 0x1000)
    struct.pack_into('<H', obj, 0x0E, 7)
    uc.mem_write(0x20001E80, bytes(obj))
    call(0x0803BED6, (0x20001E80,))

    wr(ST + 0x14, 1)
    wr(ST + 0x18, 0)
    wr(ST + 0x50, 1)
    wr(ST + 0x10, 10)
    wr(PHASE, 6, 1)
    wr(SM3, 0)

    print('pos=%d  tgt=%d  限位 lo=%d hi=%d'
          % (rd(POS), rd(CMD + 0x0A, 2), rd(LENS + 0x24, 2), rd(LENS + 0x26, 2)))
    print()
    print('%-5s %-6s %-5s %-6s %-7s %s'
          % ('tick', 'upper', 'motor', 'pos', 'done', '事件'))
    last = rd(UPPER + 4, 1)
    seq = []
    for t in range(MAXT):
        motor_model()
        call(SYSTICK, (), limit=300)
        call(DISP2, (), limit=300)
        if rd(SM3) != 3:
            call(SM3FN + 1, (), limit=800)
        ucur = rd(UPPER + 4, 1)
        if ucur in (0x09, 0x0A, 0x11, 0x12, 0x19, 0x1A, 0x1B):
            call(CMDSM, (), limit=2000)
            c3c = struct.unpack('<i', uc.mem_read(ST + 0x3C, 4))[0]
            if c3c > 0:
                wr(ST + 0x3C, c3c - 1)
        if rd(PHASE, 1) != 6:
            wr(PHASE, 6, 1)
        cur = rd(UPPER + 4, 1)
        ev = ''
        if cur != last:
            seq.append(cur)
            ev = '0x%02X -> 0x%02X' % (last, cur)
            last = cur
        if ev or t % 40 == 0:
            print('%-5d 0x%02X   0x%02X  %-6d %-7d %s'
                  % (t, cur, rd(ST + 0x50, 1), rd(POS) & 0xFFFF,
                     rd(POS + 0x12, 1), ev))
        if cur == 0xFF:
            print('*** 初始化序列走完 ***')
            break

    print()
    print('上层迁移: %s' % (', '.join('0x%02X' % s for s in seq) or '无'))
    print('终态 0x%02X  电机 0x%02X pos=%d tgt=%d done=%d tick=%d'
          % (rd(UPPER + 4, 1), rd(ST + 0x50, 1), rd(POS) & 0xFFFF,
             rd(CMD + 0x0A, 2), rd(POS + 0x12, 1), rd(TICK)))
    print('自旋应答:', SPIN)
    print('计数: ' + '  '.join('%s=%d' % (n, CNT[a]) for a, n in
                              ((SYSTICK, 'systick'), (DISP2, 'c2'), (SM3FN, 'sm3'),
                               (CMDSM, 'cmdsm'), (0x08039E02, 'iris_cmd'),
                               (0x08039F0A, 'upper'), (0x0804970A, 'exec'))))


if __name__ == '__main__':
    main()
