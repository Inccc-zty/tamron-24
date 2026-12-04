#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""t_aperture_fast2.py — ★ 光圈提速候选 v2：改 16-bit 立即数（安全，不动指令宽度）

【突破（19:30 实测）】
  光圈动作期间命中的空转循环**只有一个**：
      内层 bhs @0x08034286，260 tick 内 **39 万次**。
  循环体（0x08034268 起）：
      bl 0x0803411C      发起动作
      bl 0x080324C0      提交
      for j in range(0x12C=300):     ← 中层
          for k in range(4):         ← 内层（0x08034284: cmp r0,#4）
              bl 0x0802E5B0          ← 纯空转
  ⇒ 每发一次动作命令，固定烧 300×4 = 1200 次空转。

【改写手段】
  A. 内层 16-bit `cmp r0,#4`（@0x08034284，机器码 04 28）
     → `cmp r0,#1`（01 28）：内层 4 次 → 1 次，空转减到 1/4
  B. 中层 16-bit `bhs`（@0x0803427C，机器码 0e d2）
     → 改成立即数不可行（300 需 4 字节），故只做 A
  C. 16-bit `cmp r0,#N` 编码：001 01 Rn imm8 = 0x2000 | (Rn<<8) | imm8
     （capstone 的 MCLASS 模式会把它显示成 movs，ARMv7-M 真机解码为 cmp）

【安全性判据】
  - 上层状态机迁移序列必须与基线完全一致
  - 电机目标位置 tgt 必须一致
  - 电机实际位置 pos 必须一致（不能走偏）
  - 动作轨迹次数一致

用法: python t_aperture_fast2.py [新内层上限]
"""
import struct
import sys

import lens_sim as L
from unicorn import *
from unicorn.arm_const import *

FW = 'fw_F051_ver03.bin'
NEW = int(sys.argv[1]) if len(sys.argv) > 1 else 1
MAXT = 260

NOPCALL = 0x0802E5B0
SAFE = 0x0802E41C
UPPER, PHASE, SM3, TICK = 0x20007E70, 0x20008577, 0x200083EC, 0x200084F8
ST, POS, LENS, CMD = 0x20007874, 0x200073DC, 0x20007A14, 0x20008098
DEV_STATE = 0x20001DE0
SYSTICK, DISP2, SM3FN, CMDSM = 0x0802E154, 0x0802E380, 0x0803383A, 0x0804959A
EXEC_RET = 0x080497C8
STEP = 60
WAIT_ST = {0x0A, 0x12, 0x1A}

# ★ 改造点
CMP_INNER = 0x08034284       # 16-bit cmp r0,#4  → cmp r0,#NEW


def mk_cmp_r0_imm8(imm):
    """16-bit Thumb CMP (immediate) T1: 00101 Rn imm8 = 0x2800 | (Rn<<8) | imm8

    注意：0x2000 段是 MOVS，不是 CMP。
    （原指令 0x08034284 的机器码 0x2804 = cmp r0,#4 印证了这一点。）
    """
    return 0x2800 | (0 << 8) | (imm & 0xFF)


class Run:
    def __init__(self, patch=None):
        self.patch = patch
        self.sim = L.LensSim(FW, verbose=False, inject_iris=False)
        self.uc = self.sim.uc
        self.STOP = [False]
        self.PEND = {'moved': False}
        self.nop = 0
        self.seq = []
        self.traj = []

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

        if self.patch is not None:
            old = struct.unpack('<H', bytes(uc.mem_read(CMP_INNER, 2)))[0]
            uc.mem_write(CMP_INNER, struct.pack('<H', mk_cmp_r0_imm8(self.patch)))
            print('  补丁 0x%08X: 0x%04X -> 0x%04X (cmp r0,#4 -> cmp r0,#%d)'
                  % (CMP_INNER, old, mk_cmp_r0_imm8(self.patch), self.patch))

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
        return {
            'seq': self.seq,
            'final': self.rd(UPPER + 4, 1),
            'pos': self.rd(POS),
            'tgt': self.rd(CMD + 0x0A, 2),
            'nop': self.nop,
            'ins': self.sim.cycles - c0,
            'traj': self.traj,
        }


def report(tag, r, base=None):
    print('  %-12s 上层迁移=%-22s 终态=0x%02X pos=%-6d tgt=%-6d 空转=%-9d 指令=%d'
          % (tag, ','.join('%X' % s for s in r['seq']), r['final'], r['pos'],
             r['tgt'], r['nop'], r['ins']))
    print('               动作轨迹: %s' % [(t, tg, ps) for t, _, tg, ps in r['traj']])


def main():
    print('=' * 78)
    print('A) 基线')
    print('=' * 78)
    base = Run(None).run()
    report('基线', base)

    print('\n%s' % ('=' * 78))
    print('B) 补丁：内层 cmp r0,#4 -> cmp r0,#%d' % NEW)
    print('=' * 78)
    mod = Run(NEW).run()
    report('补丁', mod)

    print('\n%s' % ('=' * 78))
    print('对比 / 安全判据')
    print('=' * 78)
    ok = True
    for name, cond in (
            ('上层迁移序列一致', base['seq'] == mod['seq']),
            ('终态一致', base['final'] == mod['final']),
            ('电机目标一致', base['tgt'] == mod['tgt']),
            ('电机实际位置一致', base['pos'] == mod['pos']),
            ('动作轨迹条数一致', len(base['traj']) == len(mod['traj']))):
        print('  [%s] %s' % ('OK' if cond else '!!', name))
        ok = ok and cond
    if base['ins']:
        print('\n  指令数 %d -> %d  (省 %.1f%%)'
              % (base['ins'], mod['ins'],
                 (1 - mod['ins'] / float(base['ins'])) * 100))
    if base['nop']:
        print('  空转数 %d -> %d  (省 %.1f%%)'
              % (base['nop'], mod['nop'],
                 (1 - mod['nop'] / float(base['nop'])) * 100))
    print('\n  ★ 结论: %s' % ('补丁安全，动作行为完全一致' if ok
                              else '★★ 行为不一致，补丁不可用'))
    print('\nRESULT safe=%s base_nop=%d patch_nop=%d seq=%s/%s'
          % (ok, base['nop'], mod['nop'],
             ''.join('%X' % s for s in base['seq']),
             ''.join('%X' % s for s in mod['seq'])))


if __name__ == '__main__':
    main()
