#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""t_hotspot.py — 采样「光圈动作期间」的时间分布，找真正的耗时点

【为什么做这个】
  t_stack_bench 实测（原版，700 tick）：
      空转 = 840103 次 ≈ 1090 万指令
      总指令 = 211194000
  ⇒ 空转只占 **5%**。真正的大头在别处。
  光圈动作慢的根因不在空转，而在**别的指令密集区**。

【方法】
  1. 跑完整光圈闭环
  2. 用 UC_HOOK_CODE 全程采样 PC（每 N 条采一次），按地址聚类
  3. 把热点映射回函数（用 capstone 找最近的函数起点）
  4. 输出 Top 热点函数 + 每个热点被采样多少次

用法: python t_hotspot.py [max_tick]
"""
import struct
import sys
from collections import Counter

import lens_sim as L
from unicorn import *
from unicorn.arm_const import *

FW = 'fw_F051_ver03.bin'
MAXT = int(sys.argv[1]) if len(sys.argv) > 1 else 400
BASE = 0x08000000

SAFE = 0x0802E41C
UPPER, PHASE, SM3, TICK = 0x20007E70, 0x20008577, 0x200083EC, 0x200084F8
ST, POS, LENS, CMD = 0x20007874, 0x200073DC, 0x20007A14, 0x20008098
DEV_STATE = 0x20001DE0
SYSTICK, DISP2, SM3FN, CMDSM = 0x0802E154, 0x0802E380, 0x0803383A, 0x0804959A
EXEC_RET = 0x080497C8
STEP = 60
WAIT_ST = {0x0A, 0x12, 0x1A}
SAMPLE_EVERY = 97


def build_fn_index():
    """建立 地址 → 函数起点 的映射（找 push 指令）"""
    from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB, CS_MODE_MCLASS
    fw = open(FW, 'rb').read()
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS)
    md.skipdata = True
    starts = []
    for i in md.disasm(fw, BASE):
        if i.mnemonic in ('push', 'push.w'):
            starts.append(i.address)
    starts.sort()
    return starts


def fn_of(addr, starts):
    import bisect
    k = bisect.bisect_right(starts, addr) - 1
    return starts[k] if k >= 0 else 0


def main():
    starts = build_fn_index()
    sim = L.LensSim(FW, verbose=False, inject_iris=False)
    uc = sim.uc
    REGSAVE = [UC_ARM_REG_R4, UC_ARM_REG_R5, UC_ARM_REG_R6, UC_ARM_REG_R7,
               UC_ARM_REG_R8, UC_ARM_REG_R9, UC_ARM_REG_R10, UC_ARM_REG_R11,
               UC_ARM_REG_R12, UC_ARM_REG_LR, UC_ARM_REG_XPSR]
    STOP = [False]
    PEND = {'moved': False}
    pc_cnt = Counter()
    n = {'i': 0}

    def rd(a, nn=4):
        try:
            return int.from_bytes(uc.mem_read(a, nn), 'little')
        except UcError:
            return -1

    def wr(a, v, nn=4):
        uc.mem_write(a, (v & ((1 << (nn * 8)) - 1)).to_bytes(nn, 'little'))

    def on_code(u, addr, size, user):
        n['i'] += 1
        if n['i'] % SAMPLE_EVERY == 0:
            pc_cnt[addr] += 1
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

    def step(nn=1500):
        STOP[0] = False
        pc = uc.reg_read(UC_ARM_REG_PC)
        try:
            uc.emu_start(pc | 1, 0, 0, nn)
        except UcError as e:
            if e.errno not in (UC_ERR_READ_UNMAPPED, UC_ERR_WRITE_UNMAPPED,
                               UC_ERR_FETCH_UNMAPPED):
                return False
        sim.cycles += nn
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

    print('跑 %d tick，全程 PC 采样（每 %d 条采 1 次）...' % (MAXT, SAMPLE_EVERY))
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

    total = sum(pc_cnt.values())
    print('\n共采样 %d 个 PC 点，总执行指令 ≈ %d' % (total, n['i']))

    fn_cnt = Counter()
    for a, c in pc_cnt.items():
        fn_cnt[fn_of(a, starts)] += c

    print('\n' + '=' * 74)
    print('★ Top 25 热点函数（按采样占比）')
    print('=' * 74)
    for f, c in fn_cnt.most_common(25):
        print('  0x%08X  ×%-7d  %5.2f%%' % (f, c, c * 100.0 / total))

    print('\n' + '=' * 74)
    print('★ Top 25 热点单条指令')
    print('=' * 74)
    for a, c in pc_cnt.most_common(25):
        print('  0x%08X  ×%-7d  %5.2f%%   (属函数 0x%08X)'
              % (a, c, c * 100.0 / total, fn_of(a, starts)))

    print('\nRESULT sampled=%d instr=%d top_fn=%s'
          % (total, n['i'],
             ','.join('0x%08X' % f for f, _ in fn_cnt.most_common(8))))


if __name__ == '__main__':
    main()
