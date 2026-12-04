#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""t_stack_bench.py — 叠加收益基准：原版 / v5 / v5+新门

【三组对比】
  A 原版         —— 不改任何字节
  B v5           —— v5 已验证的 12 字节（9 时间门 + 3 沉淀）
  C v5 + 新门    —— 再加 0x08034284 的内层 cmp r0,#4 → #1

【v5 改动（文件偏移 → 运行地址 = 偏移 + 0x08000000）】
  9 个时间门（cmp.w sb,#N，只改第 3 字节）：
    0x3A01E 17->1  0x3A060 11->1  0x3A104 11->1  0x3A14A 17->1
    0x3A186 11->1  0x3A1F8 11->1  0x3A23C 17->1  0x3A278 11->1
    0x3A2E0 11->1
  3 个电机沉淀（movs r0,#0x32，只改第 1 字节）：
    0x49604 50->10  0x49644 50->10  0x496E2 50->10

【新门（本轮发现）】
  0x08034284: cmp r0,#4 (0x2804) → cmp r0,#1 (0x2801)
    位置：光圈动作路径上唯一的空转循环的内层上限
    依据：t_action_spin.py 实测 260 tick 内该循环命中 39 万次

【度量指标】
  - 上层状态机迁移序列（必须一致）
  - 电机目标 tgt / 实际位置 pos（必须一致）
  - 动作轨迹条数（必须一致）
  - 空转次数、总指令数（收益）
  - ★ 动作到达目标的 tick 数（真实提速量）

用法: python t_stack_bench.py
"""
import struct

import lens_sim as L
from unicorn import *
from unicorn.arm_const import *

FW = 'fw_F051_ver03.bin'
MAXT = 700
STEP = 60

NOPCALL = 0x0802E5B0
SAFE = 0x0802E41C
UPPER, PHASE, SM3, TICK = 0x20007E70, 0x20008577, 0x200083EC, 0x200084F8
ST, POS, LENS, CMD = 0x20007874, 0x200073DC, 0x20007A14, 0x20008098
DEV_STATE = 0x20001DE0
SYSTICK, DISP2, SM3FN, CMDSM = 0x0802E154, 0x0802E380, 0x0803383A, 0x0804959A
EXEC_RET = 0x080497C8
WAIT_ST = {0x0A, 0x12, 0x1A}

# v5：文件偏移, 原值, 新值
V5_GATES = [(0x3A01E, 17, 1), (0x3A060, 11, 1), (0x3A104, 11, 1),
            (0x3A14A, 17, 1), (0x3A186, 11, 1), (0x3A1F8, 11, 1),
            (0x3A23C, 17, 1), (0x3A278, 11, 1), (0x3A2E0, 11, 1)]
V5_SETTLE = [(0x49604, 50, 10), (0x49644, 50, 10), (0x496E2, 50, 10)]

NEW_GATE_ADDR = 0x08034284      # cmp r0,#4
NEW_GATE_OLD = 0x2804
NEW_GATE_NEW = 0x2801


class Run:
    def __init__(self, use_v5=False, use_new=False):
        self.use_v5 = use_v5
        self.use_new = use_new
        self.sim = L.LensSim(FW, verbose=False, inject_iris=False)
        self.uc = self.sim.uc
        self.STOP = [False]
        self.PEND = {'moved': False}
        self.nop = 0
        self.seq = []
        self.traj = []
        self.arrive_tick = None

    def rd(self, a, n=4):
        try:
            return int.from_bytes(self.uc.mem_read(a, n), 'little')
        except UcError:
            return -1

    def wr(self, a, v, n=4):
        self.uc.mem_write(a, (v & ((1 << (n * 8)) - 1)).to_bytes(n, 'little'))

    def hook(self):
        uc = self.uc
        REGSAVE = [UC_ARM_REG_R4, UC_ARM_REG_R5, UC_ARM_REG_R6, UC_ARM_REG_R7,
                   UC_ARM_REG_R8, UC_ARM_REG_R9, UC_ARM_REG_R10, UC_ARM_REG_R11,
                   UC_ARM_REG_R12, UC_ARM_REG_LR, UC_ARM_REG_XPSR]

        def on_code(u, addr, size, user):
            if addr == NOPCALL:
                self.nop += 1
            elif addr == EXEC_RET:
                tgt = self.rd(CMD + 0x0A, 2)
                pos = self.rd(POS)
                self.traj.append((self.rd(TICK), self.rd(UPPER + 4, 1), tgt, pos))
                if pos == tgt:
                    self.wr(POS + 0x12, 2, 1)
                else:
                    self.PEND['moved'] = True
            elif addr == 0x0804979E:
                self.wr(TICK, (self.rd(TICK) + 1) & 0xFFFFFFFF)
            elif addr == 0x080496A2:
                self.wr(POS, self.rd(LENS + 0x26, 2))
            elif addr == 0x080496BC:
                self.wr(POS, self.rd(LENS + 0x24, 2))
            elif addr == 0x08049782:
                u.mem_write(0x200082D0 + 7, b'\x00')
            if addr == SAFE:
                self.STOP[0] = True
                u.emu_stop()

        for a in (NOPCALL, EXEC_RET, 0x0804979E, 0x080496A2, 0x080496BC,
                  0x08049782, SAFE):
            uc.hook_add(UC_HOOK_CODE, on_code, begin=a, end=a)

    def step(self, n=1500):
        self.STOP[0] = False
        pc = self.uc.reg_read(UC_ARM_REG_PC)
        try:
            self.uc.emu_start(pc | 1, 0, 0, n)
        except UcError as e:
            if e.errno not in (UC_ERR_READ_UNMAPPED, UC_ERR_WRITE_UNMAPPED,
                               UC_ERR_FETCH_UNMAPPED):
                return False
        self.sim.cycles += n
        self.sim._refresh_devices()
        return True

    def to_safe(self, lim=9000):
        for _ in range(lim):
            if self.uc.reg_read(UC_ARM_REG_PC) == SAFE:
                return True
            self.STOP[0] = False
            if not self.step(2000):
                break
            if self.STOP[0]:
                return True
        return False

    def call(self, addr, args=(), limit=2500):
        keep = {r: self.uc.reg_read(r) for r in
                (UC_ARM_REG_R4, UC_ARM_REG_R5, UC_ARM_REG_R6, UC_ARM_REG_R7,
                 UC_ARM_REG_R8, UC_ARM_REG_R9, UC_ARM_REG_R10, UC_ARM_REG_R11,
                 UC_ARM_REG_R12, UC_ARM_REG_LR, UC_ARM_REG_XPSR)}
        sp = self.uc.reg_read(UC_ARM_REG_SP)
        for i, v in enumerate(args):
            self.uc.reg_write(UC_ARM_REG_R0 + i, v)
        ret, ok = -1, False
        self.uc.reg_write(UC_ARM_REG_LR, SAFE | 1)
        self.uc.reg_write(UC_ARM_REG_PC, addr | 1)
        for _ in range(limit):
            self.STOP[0] = False
            if not self.step(1000):
                break
            if self.STOP[0]:
                ret = self.uc.reg_read(UC_ARM_REG_R0)
                ok = True
                break
        self.uc.reg_write(UC_ARM_REG_SP, sp)
        for r, v in keep.items():
            self.uc.reg_write(r, v)
        return ok, ret

    def motor_model(self):
        if not self.PEND['moved']:
            return
        tgt = self.rd(CMD + 0x0A, 2)
        pos = self.rd(POS)
        if tgt in (0, 0xFFFF) or tgt < 0:
            return
        if pos != tgt:
            pos = min(pos + STEP, tgt) if pos < tgt else max(pos - STEP, tgt)
            self.wr(POS, pos & 0xFFFFFFFF)
        if self.rd(POS) == tgt and self.rd(ST + 0x50, 1) == 0x0B:
            self.wr(POS + 0x12, 1, 1)
            self.PEND['moved'] = False

    def run(self):
        uc = self.uc
        self.hook()
        uc.reg_write(UC_ARM_REG_MSP, struct.unpack('<I', self.sim.fw[0:4])[0])
        uc.reg_write(UC_ARM_REG_PC, 0x08003450)
        uc.reg_write(UC_ARM_REG_XPSR, 0)
        assert self.to_safe(), 'boot 失败'

        if self.use_v5:
            for (off, old, new) in V5_GATES:
                a = 0x08000000 + off
                # 立即数在指令 +2 处，是**单个字节**
                cur = bytes(uc.mem_read(a + 2, 1))[0]
                assert cur == old, 'v5 门 %08X 期望 %d 实际 %d' % (a, old, cur)
                uc.mem_write(a + 2, bytes([new]))
            for (off, old, new) in V5_SETTLE:
                a = 0x08000000 + off
                cur = bytes(uc.mem_read(a, 1))[0]
                assert cur == old, 'v5 沉淀 %08X 期望 %d 实际 %d' % (a, old, cur)
                uc.mem_write(a, bytes([new]))
        if self.use_new:
            cur = struct.unpack('<H', bytes(uc.mem_read(NEW_GATE_ADDR, 2)))[0]
            assert cur == NEW_GATE_OLD, '新门期望 %04X 实际 %04X' % (
                NEW_GATE_OLD, cur)
            uc.mem_write(NEW_GATE_ADDR, struct.pack('<H', NEW_GATE_NEW))

        self.wr(DEV_STATE, 1)
        obj = bytearray(0x20)
        struct.pack_into('<H', obj, 0x04, 0x1000)
        struct.pack_into('<H', obj, 0x06, 0x1000)
        struct.pack_into('<H', obj, 0x0E, 7)
        uc.mem_write(0x20001E80, bytes(obj))
        self.call(0x0803BED6, (0x20001E80,))
        self.wr(ST + 0x14, 1)
        self.wr(ST + 0x18, 0)
        self.wr(ST + 0x50, 1)
        self.wr(ST + 0x10, 10)
        self.wr(PHASE, 6, 1)
        self.wr(SM3, 0)

        c0 = self.sim.cycles
        last = self.rd(UPPER + 4, 1)
        for t in range(MAXT):
            self.motor_model()
            self.call(SYSTICK, (), limit=300)
            self.call(DISP2, (), limit=300)
            if self.rd(SM3) != 3:
                self.call(SM3FN + 1, (), limit=800)
            if self.rd(ST + 0x50, 1) == 0x0B:
                self.wr(ST + 0x38, 0, 1)
                self.wr(ST + 0x50, 0)
            if self.rd(ST + 0x50, 1) != 0:
                self.call(CMDSM, (), limit=2500)
                c3c = struct.unpack('<i', uc.mem_read(ST + 0x3C, 4))[0]
                if c3c > 0:
                    self.wr(ST + 0x3C, c3c - 1)
            if self.rd(PHASE, 1) != 6:
                self.wr(PHASE, 6, 1)
            cur = self.rd(UPPER + 4, 1)
            if cur != last:
                self.seq.append(cur)
                last = cur
            if cur in WAIT_ST:
                if self.rd(POS) == self.rd(CMD + 0x0A, 2):
                    self.wr(POS + 0x12, 2 if cur == 0x12 else 1, 1)
                    if self.arrive_tick is None:
                        self.arrive_tick = t
        return {
            'seq': self.seq,
            'final': self.rd(UPPER + 4, 1),
            'pos': self.rd(POS),
            'tgt': self.rd(CMD + 0x0A, 2),
            'nop': self.nop,
            'ins': self.sim.cycles - c0,
            'traj': self.traj,
            'arrive': self.arrive_tick,
        }


def main():
    print('=' * 78)
    print('A) 原版')
    print('=' * 78)
    a = Run(False, False).run()
    print('  seq=%s 终态=0x%02X pos=%d tgt=%d 空转=%d 指令=%d 到达tick=%s' % (','.join('%X' % s for s in a['seq']), a['final'], a['pos'], a['tgt'], a['nop'], a['ins'], a['arrive']))

    print('\n%s' % ('=' * 78))
    print('B) v5')
    print('=' * 78)
    b = Run(True, False).run()
    print('  seq=%s 终态=0x%02X pos=%d tgt=%d 空转=%d 指令=%d 到达tick=%s'
          % (','.join('%X' % s for s in b['seq']), b['final'], b['pos'],
             b['tgt'], b['nop'], b['ins'], b['arrive']))

    print('\n%s' % ('=' * 78))
    print('C) v5 + 新门(0x08034284 内层 4->1)')
    print('=' * 78)
    c = Run(True, True).run()
    print('  seq=%s 终态=0x%02X pos=%d tgt=%d 空转=%d 指令=%d 到达tick=%s'
          % (','.join('%X' % s for s in c['seq']), c['final'], c['pos'],
             c['tgt'], c['nop'], c['ins'], c['arrive']))

    print('\n' + '=' * 78)
    print('对比')
    print('=' * 78)
    print('  上层序列  A=%s' % ''.join('%X' % s for s in a['seq']))
    print('            B=%s' % ''.join('%X' % s for s in b['seq']))
    print('            C=%s' % ''.join('%X' % s for s in c['seq']))
    print('  目标位置  A=%d B=%d C=%d  %s'
          % (a['tgt'], b['tgt'], c['tgt'],
             '✓一致' if a['tgt'] == b['tgt'] == c['tgt'] else '✗'))
    print('  实际位置  A=%d B=%d C=%d  %s'
          % (a['pos'], b['pos'], c['pos'],
             '✓一致' if a['pos'] == b['pos'] == c['pos'] else '✗'))
    print('  空转次数  A=%d B=%d C=%d' % (a['nop'], b['nop'], c['nop']))
    if a['nop']:
        print('            B 省 %.1f%%   C 省 %.1f%%'
              % ((1 - b['nop'] / float(a['nop'])) * 100,
                 (1 - c['nop'] / float(a['nop'])) * 100))
    print('  总指令数  A=%d B=%d C=%d' % (a['ins'], b['ins'], c['ins']))
    if a['ins']:
        print('            B 省 %.1f%%   C 省 %.1f%%'
              % ((1 - b['ins'] / float(a['ins'])) * 100,
                 (1 - c['ins'] / float(a['ins'])) * 100))
    print('  到达tick  A=%s B=%s C=%s' % (a['arrive'], b['arrive'], c['arrive']))


if __name__ == '__main__':
    main()
