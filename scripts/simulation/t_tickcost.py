#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""t_tickcost.py — 定位「每个 tick 的 73 万条指令」花在哪

【关键事实（t_stack_bench 实测）】
  原版跑一次光圈动作 = 211194000 条指令 / 287 tick
  ⇒ **每个 tick 约 73.6 万条指令**
  真机 1 ms @72MHz 只有 7.2 万指令周期
  ⇒ 固件在 1 ms 内要干约 10 倍的活 —— 这才是「慢」的本质。
  ⇒ 而空转只占 5%（840103 × 13 ≈ 1090 万指令）。

【本脚本】
  1. 分别测 SYSTICK / DISP2 / SM3FN / CMDSM 四个被调用者各花多少指令
  2. 对最重的那个做 PC 采样找内部热点
  3. 找出真正的限速点

用法: python t_tickcost.py [max_tick]
"""
import struct
import sys
from collections import Counter

import lens_sim as L
from unicorn import *
from unicorn.arm_const import *

FW = 'fw_F051_ver03.bin'
MAXT = int(sys.argv[1]) if len(sys.argv) > 1 else 120
BASE = 0x08000000

SAFE = 0x0802E41C
UPPER, PHASE, SM3, TICK = 0x20007E70, 0x20008577, 0x200083EC, 0x200084F8
ST, POS, LENS, CMD = 0x20007874, 0x200073DC, 0x20007A14, 0x20008098
DEV_STATE = 0x20001DE0
SYSTICK, DISP2, SM3FN, CMDSM = 0x0802E154, 0x0802E380, 0x0803383A, 0x0804959A
EXEC_RET = 0x080497C8
STEP = 60
WAIT_ST = {0x0A, 0x12, 0x1A}

NAMES = {SYSTICK: 'SYSTICK 0x0802E154', DISP2: 'DISP2 0x0802E380',
         SM3FN: 'SM3FN 0x0803383A', CMDSM: 'CMDSM 0x0804959A'}


def main():
    sim = L.LensSim(FW, verbose=False, inject_iris=False)
    uc = sim.uc
    REGSAVE = [UC_ARM_REG_R4, UC_ARM_REG_R5, UC_ARM_REG_R6, UC_ARM_REG_R7,
               UC_ARM_REG_R8, UC_ARM_REG_R9, UC_ARM_REG_R10, UC_ARM_REG_R11,
               UC_ARM_REG_R12, UC_ARM_REG_LR, UC_ARM_REG_XPSR]
    STOP = [False]
    PEND = {'moved': False}
    COST = Counter()
    CALLS = Counter()

    def rd(a, n=4):
        try:
            return int.from_bytes(uc.mem_read(a, n), 'little')
        except UcError:
            return -1

    def wr(a, v, n=4):
        uc.mem_write(a, (v & ((1 << (n * 8)) - 1)).to_bytes(n, 'little'))

    def on_code(u, addr, size, user):
        if addr in NAMES:
            COST[addr] += 0      # 占位，真正统计在 call() 里
        if addr == EXEC_RET:
            tgt = rd(CMD + 0x0A, 2)
            pos = rd(POS)
            if pos == tgt:
                wr(POS + 0x12, 2, 1)
            else:
                PEND['moved'] = True
        elif addr == 0x0804979E:
            wr(TICK, (rd(TICK) + 1) & 0xFFFFFFFF)
        elif addr == 0x080496A2:
            wr(POS, rd(LENS + 0x26, 2))
        elif addr == 0x080496BC:
            wr(POS, rd(LENS + 0x24, 2))
        elif addr == 0x08049782:
            u.mem_write(0x200082D0 + 7, b'\x00')
        if addr == SAFE:
            STOP[0] = True
            u.emu_stop()

    uc.hook_add(UC_HOOK_CODE, on_code)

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
        c0 = sim.cycles
        for _ in range(limit):
            STOP[0] = False
            if not step(1000):
                break
            if STOP[0]:
                ret = uc.reg_read(UC_ARM_REG_R0)
                ok = True
                break
        COST[addr] += sim.cycles - c0
        CALLS[addr] += 1
        uc.reg_write(UC_ARM_REG_SP, sp)
        for r, v in keep.items():
            uc.reg_write(r, v)
        return ok, ret

    def motor_model():
        if not PEND['moved']:
            return
        tgt = rd(CMD + 0x0A, 2)
        pos = rd(POS)
        if tgt in (0, 0xFFFF) or tgt < 0:
            return
        if pos != tgt:
            pos = min(pos + STEP, tgt) if pos < tgt else max(pos - STEP, tgt)
            wr(POS, pos & 0xFFFFFFFF)
        if rd(POS) == tgt and rd(ST + 0x50, 1) == 0x0B:
            wr(POS + 0x12, 1, 1)
            PEND['moved'] = False

    uc.reg_write(UC_ARM_REG_MSP, struct.unpack('<I', sim.fw[0:4])[0])
    uc.reg_write(UC_ARM_REG_PC, 0x08003450)
    uc.reg_write(UC_ARM_REG_XPSR, 0)
    assert to_safe(), 'boot 失败'

    wr(DEV_STATE, 1)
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

    c0 = sim.cycles
    last = rd(UPPER + 4, 1)
    for t in range(MAXT):
        motor_model()
        call(SYSTICK, (), limit=300)
        call(DISP2, (), limit=300)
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
        if rd(PHASE, 1) != 6:
            wr(PHASE, 6, 1)
        cur = rd(UPPER + 4, 1)
        if cur != last:
            last = cur
        if cur in WAIT_ST:
            if rd(POS) == rd(CMD + 0x0A, 2):
                wr(POS + 0x12, 2 if cur == 0x12 else 1, 1)
    total = sim.cycles - c0

    print('=' * 74)
    print('跑 %d tick，总指令 = %d  (每 tick %.1f 万)' %
          (MAXT, total, total / MAXT / 10000.0))
    print('=' * 74)
    acc = 0
    for a, c in COST.most_common():
        acc += c
        print('  %-24s 指令=%-12d (%5.1f%%)  调用=%d  每次均 %d'
              % (NAMES.get(a, '0x%08X' % a), c, c * 100.0 / total,
                 CALLS[a], c // max(1, CALLS[a])))
    print('  %-24s 指令=%-12d (%5.1f%%)' % ('其他（闭包内联等）',
                                          total - acc,
                                          (total - acc) * 100.0 / total))

    print('\n★ 结论')
    print('  每 tick 的指令量 = %.1f 万；真机 1ms @72MHz 只有 7.2 万指令周期'
          % (total / MAXT / 10000.0))
    print('  ⇒ 固件每个 tick 要干约 %.1f 倍于 1ms 能跑的活'
          % (total / MAXT / 72000.0))


if __name__ == '__main__':
    main()
