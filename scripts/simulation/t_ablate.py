#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""t_ablate.py — 消融实验：逐项去掉 ignite9 的手工伪造，看闭环是否成立

【背景】
  t_ignite9.py 跑通了完整光圈闭环（上层 0x00→0x0A，电机 17512→350），
  但它有 4 处「手工伪造」：
    F1  call(0x0803BED6, (0x20001E80,))  ← 直接调 messageType 0x03 处理器
    F2  wr(ST+0x14,1) wr(ST+0x18,0) wr(ST+0x50,1) wr(ST+0x10,10)  ← 电机状态机初始化
    F3  wr(PHASE, 6)                    ← 系统阶段伪造成 6
    F4  wr(SM3, 0)                      ← 上层状态机变量清零

  固件里唯一写 PHASE=6 的地方是 类1[+0x08] = 0x08033777，
  它从没被 boot 序列调用 → F3 一定是「仿真人造的」。

【本实验】
  跑 A/B/C/D/E 五组，每组只留部分伪造，看上层状态机还能否推进。
  结论用于回答：协议点火到底还缺哪一块。

用法: python t_ablate.py
"""
import struct
import sys

import lens_sim as L
from unicorn import *
from unicorn.arm_const import *

FW = 'fw_F051_ver03.bin'
MAXT = int(sys.argv[1]) if len(sys.argv) > 1 else 260

SAFE = 0x0802E41C
UPPER, PHASE, SM3, TICK = 0x20007E70, 0x20008577, 0x200083EC, 0x200084F8
ST, POS, LENS, CMD = 0x20007874, 0x200073DC, 0x20007A14, 0x20008098
CMDBYTE = 0x200082D0 + 7
DEV_STATE = 0x20001DE0

SYSTICK, DISP2, SM3FN, CMDSM = 0x0802E154, 0x0802E380, 0x0803383A, 0x0804959A
EXEC_RET = 0x080497C8
STEP = 60


class Run:
    def __init__(self, name, f1=True, f2=True, f3=True, f4=True):
        self.name = name
        self.f = (f1, f2, f3, f4)
        self.sim = L.LensSim(FW, verbose=False, inject_iris=False)
        self.uc = self.sim.uc
        self.STOP = [False]
        self.PEND = {'moved': False, 'hit': 0}
        self.CNT = {}
        self.TRAJ = []

    def rd(self, a, n=4):
        try:
            return int.from_bytes(self.uc.mem_read(a, n), 'little')
        except UcError:
            return -1

    def wr(self, a, v, n=4):
        self.uc.mem_write(a, (v & ((1 << (n * 8) - 1))).to_bytes(n, 'little')
                          if False else (v & ((1 << (n * 8)) - 1)).to_bytes(n, 'little'))

    def hook(self):
        uc = self.uc

        def on_code(u, addr, size, user):
            if addr == EXEC_RET:
                tgt = self.rd(CMD + 0x0A, 2)
                pos = self.rd(POS)
                self.TRAJ.append((self.rd(TICK), self.rd(UPPER + 4, 1), tgt, pos))
                if pos == tgt:
                    self.wr(POS + 0x12, 2, 1)
                else:
                    self.PEND['moved'] = True
            if addr == 0x0804979E:
                self.wr(TICK, (self.rd(TICK) + 1) & 0xFFFFFFFF)
            if addr == 0x080496A2:
                self.wr(POS, self.rd(LENS + 0x26, 2))
            if addr == 0x080496BC:
                self.wr(POS, self.rd(LENS + 0x24, 2))
            if addr == 0x08049782:
                u.mem_write(CMDBYTE, b'\x00')
            if addr == SAFE:
                self.STOP[0] = True
                u.emu_stop()

        for a in (EXEC_RET, 0x0804979E, 0x080496A2, 0x080496BC,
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
            self.PEND['hit'] += 1

    def run(self):
        uc = self.uc
        self.hook()
        uc.reg_write(UC_ARM_REG_MSP, struct.unpack('<I', self.sim.fw[0:4])[0])
        uc.reg_write(UC_ARM_REG_PC, 0x08003450)
        uc.reg_write(UC_ARM_REG_XPSR, 0)
        assert self.to_safe(), 'boot 失败'
        f1, f2, f3, f4 = self.f

        # F1: 直接调 messageType 0x03 处理器（伪造描述符）
        if f1:
            self.wr(DEV_STATE, 1)
            obj = bytearray(0x20)
            struct.pack_into('<H', obj, 0x04, 0x1000)
            struct.pack_into('<H', obj, 0x06, 0x1000)
            struct.pack_into('<H', obj, 0x0E, 7)
            uc.mem_write(0x20001E80, bytes(obj))
            self.call(0x0803BED6, (0x20001E80,))
        # F2: 电机状态机初始化
        if f2:
            self.wr(ST + 0x14, 1)
            self.wr(ST + 0x18, 0)
            self.wr(ST + 0x50, 1)
            self.wr(ST + 0x10, 10)
        # F3: PHASE = 6
        if f3:
            self.wr(PHASE, 6, 1)
        # F4: SM3 = 0
        if f4:
            self.wr(SM3, 0)

        last = self.rd(UPPER + 4, 1)
        seq = []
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
            if f3 and self.rd(PHASE, 1) != 6:
                self.wr(PHASE, 6, 1)
            cur = self.rd(UPPER + 4, 1)
            if cur != last:
                seq.append(cur)
                last = cur
            if cur in (0x0A, 0x12, 0x1A):
                # 到达等待位
                if self.rd(POS) == self.rd(CMD + 0x0A, 2):
                    self.wr(POS + 0x12, 2 if cur == 0x12 else 1, 1)
            if cur == 0xFF:
                break
        return {
            'seq': seq,
            'final': self.rd(UPPER + 4, 1),
            'pos': self.rd(POS),
            'tgt': self.rd(CMD + 0x0A, 2),
            'phase': self.rd(PHASE, 1),
            'traj': len(self.TRAJ),
            'moved': any(t[2] != t[3] for t in self.TRAJ),
        }


CASES = [
    ('A 全部伪造（= ignite9 基线）', True, True, True, True),
    ('B 去掉 F3(PHASE=6)  ', True, True, False, True),
    ('C 去掉 F2(电机初始化)', True, False, True, True),
    ('D 去掉 F1(直接调处理器)', False, True, True, True),
    ('E 去掉 F4(SM3=0)     ', True, True, True, False),
    ('F 只留 F1+F2（去F3F4）', True, True, False, False),
]


def main():
    print('=' * 78)
    print('消融实验：ignite9 的 4 处手工伪造各自必要性')
    print('=' * 78)
    for (name, f1, f2, f3, f4) in CASES:
        r = Run(name, f1, f2, f3, f4)
        try:
            res = r.run()
        except Exception as e:
            print('%-24s  ★异常: %s' % (name, e))
            continue
        seq = ','.join('%X' % s for s in res['seq'])
        print('%-24s 上层迁移=[%s] 终态=%02X pos=%d tgt=%d PHASE=%d 轨迹=%d%s'
              % (name, seq, res['final'], res['pos'], res['tgt'],
                 res['phase'], res['traj'],
                 '  ★电机真的动了' if res['moved'] else ''))
    print('=' * 78)


if __name__ == '__main__':
    main()
