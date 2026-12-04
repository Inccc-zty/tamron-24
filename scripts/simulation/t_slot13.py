#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""t_slot13.py — 抓 class1 槽13 在真实 tick 里的行为（PC 分布 + 分支）

【已知】
  class1 槽表 0x20007674，每槽 8 字节，[+0]=函数指针 [+4]=state
  槽13: obj=0x20001D20  func=0x0803FB4D  state=1
  派发器 0x0802E35C 每 tick 扫 16 槽，state==1 就 blx
  实测 SYSTICK 占每 tick 指令的 99.1%

【本脚本】
  在真实 tick 循环里 hook 0x0803FB4C，统计：
    1. 每 tick 被调用几次
    2. 每次调用执行了多少指令（用 PC 采样估算）
    3. PC 热点分布（找它内部的重循环）
    4. 它读写的关键 RAM

用法: python t_slot13.py [max_tick]
"""
import struct
import sys
from collections import Counter

import lens_sim as L
from unicorn import *
from unicorn.arm_const import *

FW = 'fw_F051_ver03.bin'
MAXT = int(sys.argv[1]) if len(sys.argv) > 1 else 60
BASE = 0x08000000

SLOT13 = 0x0803FB4C
SAFE = 0x0802E41C
UPPER, PHASE, SM3, TICK = 0x20007E70, 0x20008577, 0x200083EC, 0x200084F8
ST, POS, LENS, CMD = 0x20007874, 0x200073DC, 0x20007A14, 0x20008098
DEV_STATE = 0x20001DE0
SYSTICK, DISP2, SM3FN, CMDSM = 0x0802E154, 0x0802E380, 0x0803383A, 0x0804959A
EXEC_RET = 0x080497C8
STEP = 60
WAIT_ST = {0x0A, 0x12, 0x1A}

SLOT13_OBJ = 0x20001D20


def build_fn_index():
    from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB, CS_MODE_MCLASS
    fw = open(FW, 'rb').read()
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS)
    md.skipdata = True
    starts = sorted(i.address for i in md.disasm(fw, BASE)
                     if i.mnemonic in ('push', 'push.w'))
    return starts


def main():
    starts = build_fn_index()
    import bisect

    def fn_of(a):
        k = bisect.bisect_right(starts, a) - 1
        return starts[k] if k >= 0 else 0

    sim = L.LensSim(FW, verbose=False, inject_iris=False)
    uc = sim.uc
    REGSAVE = [UC_ARM_REG_R4, UC_ARM_REG_R5, UC_ARM_REG_R6, UC_ARM_REG_R7,
               UC_ARM_REG_R8, UC_ARM_REG_R9, UC_ARM_REG_R10, UC_ARM_REG_R11,
               UC_ARM_REG_R12, UC_ARM_REG_LR, UC_ARM_REG_XPSR]
    STOP = [False]
    PEND = {'moved': False}
    calls = {'n': 0}
    inside = {'on': False}
    pc_in = Counter()
    fn_in = Counter()
    pc_all = Counter()
    objw = []

    def rd(a, n=4):
        try:
            return int.from_bytes(uc.mem_read(a, n), 'little')
        except UcError:
            return -1

    def wr(a, v, n=4):
        uc.mem_write(a, (v & ((1 << (n * 8)) - 1)).to_bytes(n, 'little'))

    def on_code(u, addr, size, user):
        pc_all[addr] += 1
        if addr == SLOT13:
            calls['n'] += 1
            inside['on'] = True
            objw.append((rd(SLOT13_OBJ), rd(SLOT13_OBJ + 4),
                         rd(SLOT13_OBJ + 8)))
            return
        if inside['on']:
            pc_in[addr] += 1
            fn_in[fn_of(addr)] += 1
            # 槽13 出口：pop.w {r4..r8,lr} 之后的 ret
            if addr == 0x0803FC72 or addr == 0x0803FC6E:
                pass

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
            self_hit = False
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

    print('跑 %d tick，hook 槽13 入口 0x%08X ...' % (MAXT, SLOT13))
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

    print('\n总指令 = %d  (每 tick %.1f 万)' % (total, total / MAXT / 10000.0))
    print('槽13 被调用 %d 次（每 tick %.1f 次）' % (calls['n'],
                                          calls['n'] / float(MAXT)))
    print('槽13 内部 PC 采样 = %d 条（占全部 %.1f%%）'
          % (sum(pc_in.values()), sum(pc_in.values()) * 100.0 / max(1, total)))

    print('\n★ 槽13 内部 Top 20 指令:')
    for a, c in pc_in.most_common(20):
        print('  0x%08X  ×%-7d  (函数 0x%08X)' % (a, c, fn_of(a)))

    print('\n★ 槽13 内部 Top 12 函数:')
    for f, c in fn_in.most_common(12):
        print('  0x%08X  ×%-7d  %5.1f%%'
              % (f, c, c * 100.0 / max(1, sum(fn_in.values()))))

    print('\n★ 全部执行 Top 12 函数（对照）:')
    fn_all = Counter()
    for a, c in pc_all.items():
        fn_all[fn_of(a)] += c
    for f, c in fn_all.most_common(12):
        print('  0x%08X  ×%-7d  %5.1f%%'
              % (f, c, c * 100.0 / max(1, sum(pc_all.values()))))

    print('\n槽13 obj (0x20001D20) 前 8 字节快照（前 3 次）: %s' % objw[:3])

    print('\nRESULT ticks=%d instr=%d slot13_calls=%d slot13_pcs=%d'
          % (MAXT, total, calls['n'], sum(pc_in.values())))


if __name__ == '__main__':
    main()
