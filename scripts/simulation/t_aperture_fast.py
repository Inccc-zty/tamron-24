#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""t_aperture_fast.py — ★★ 光圈提速候选：缩短动作期的空转延时

【突破（2026-10-20 19:30 实测）】
  全固件 99 处软件忙等中，**光圈动作期间只命中 1 处**：
      0x08034286（内层 bhs），260 tick 内命中 **39 万次**。
  该循环结构（0x08034268 起）：
      bl 0x0803411C        发起动作
      bl 0x080324C0        提交
      for j in range(0x12C=300):        ← ★ 中层上限，可改
          for k in range(4):
              bl 0x0802E5B0             ← 纯空转
      ⇒ 每发一次动作命令，固定烧 300×4 = 1200 次空转
      ⇒ 39 万次空转 ≈ 500 万指令 ≈ 70ms @72MHz

  ★ 这就是「光圈慢」在软件层的具体形态：**发命令后强制等 1200 次空转**。

【本脚本】
  1. 基线：跑闭环，测光圈动作总耗时（指令数 / tick 数 / 空转数）
  2. 把中层上限 0x12C(300) 改小（0x08034278 的 imm12），重跑
  3. 对比：动作是否照样到位（pos == tgt）、是否变快、电机是否走偏

【安全性检查】
  - 动作必须仍然到位（pos==tgt），不能走偏
  - 上层状态机迁移序列必须与基线一致

用法: python t_aperture_fast.py [新上限]
"""
import struct
import sys
from collections import Counter

import lens_sim as L
from unicorn import *
from unicorn.arm_const import *

FW = 'fw_F051_ver03.bin'
NEW = int(sys.argv[1]) if len(sys.argv) > 1 else 30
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

# ★ 改造点：0x08034278 的 `cmp.w r0, #0x12c`（中层上限 300）
CMP_SITE = 0x08034278
ORIG_IMM = 0x12C


def patch_cmp_imm(uc, addr, new_imm):
    """Thumb-2 `cmp.w r0, #imm` 立即数改写。

    编码：hw1 = 1111 0 i 1 1 1111 0 | Rn ...   (T3)
          hw2 = 0 imm3 Rd imm8
    本例 cmp.w r0,#0x12C：
        imm12 = 0x12C = 0b0001_0010_1100
        imm3 = imm12[11:9] = 001, imm8 = imm12[7:0] = 0x2C
        →  hw2 = 0<<15 | 001<<12 | 0<<8 | 0x2C = 0x102C
    改写时：imm3' = new>>8, imm8' = new&0xFF，保留 hw1 与 Rd 字段。
    """
    hw1 = struct.unpack('<H', bytes(uc.mem_read(addr, 2)))[0]
    hw2 = struct.unpack('<H', bytes(uc.mem_read(addr + 2, 2)))[0]
    if (hw1 & 0xFBF0) != 0xF1B0:
        return None
    rd_field = hw2 & 0xF0
    imm3 = (hw2 >> 12) & 0x7
    imm8 = hw2 & 0xFF
    old = (imm3 << 8) | imm8
    if old != ORIG_IMM:
        return None
    n3 = (new_imm >> 8) & 0x7
    n8 = new_imm & 0xFF
    nhw2 = (n3 << 12) | rd_field | n8
    uc.mem_write(addr + 2, struct.pack('<H', nhw2))
    return old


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
            old = patch_cmp_imm(uc, CMP_SITE, self.patch)
            print('  补丁: 0x%08X imm %s -> %d' % (CMP_SITE, old, self.patch))
            if old is None:
                print('  ★ 补丁失败（编码不匹配）')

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
        ins = self.sim.cycles - c0
        return {
            'seq': self.seq,
            'final': self.rd(UPPER + 4, 1),
            'pos': self.rd(POS),
            'tgt': self.rd(CMD + 0x0A, 2),
            'nop': self.nop,
            'ins': ins,
            'traj': self.traj,
            'reached': self.rd(POS) == self.rd(CMD + 0x0A, 2),
        }


def main():
    print('=' * 78)
    print('A) 基线（不补丁）')
    print('=' * 78)
    base = Run(None).run()
    print('  上层迁移 = %s' % ','.join('%X' % s for s in base['seq']))
    print('  终态=0x%02X  pos=%d  tgt=%d  到位=%s'
          % (base['final'], base['pos'], base['tgt'], base['reached']))
    print('  空转次数 = %d   总指令 = %d' % (base['nop'], base['ins']))
    print('  动作轨迹: %s' % [(t, tg, ps) for t, _, tg, ps in base['traj']])

    print('\n%s' % ('=' * 78))
    print('B) 补丁：中层上限 0x12C(300) -> %d' % NEW)
    print('=' * 78)
    mod = Run(NEW).run()
    print('  上层迁移 = %s' % ','.join('%X' % s for s in mod['seq']))
    print('  终态=0x%02X  pos=%d  tgt=%d  到位=%s'
          % (mod['final'], mod['pos'], mod['tgt'], mod['reached']))
    print('  空转次数 = %d   总指令 = %d' % (mod['nop'], mod['ins']))
    print('  动作轨迹: %s' % [(t, tg, ps) for t, _, tg, ps in mod['traj']])

    print('\n%s' % ('=' * 78))
    print('对比')
    print('=' * 78)
    same_seq = base['seq'] == mod['seq']
    print('  上层序列一致 : %s' % same_seq)
    print('  仍然到位     : 基线=%s 补丁=%s' % (base['reached'], mod['reached']))
    print('  目标位置一致 : 基线 tgt=%d 补丁 tgt=%d  %s'
          % (base['tgt'], mod['tgt'], '✓' if base['tgt'] == mod['tgt'] else '✗'))
    print('  电机实际位置 : 基线 pos=%d 补丁 pos=%d  %s'
          % (base['pos'], mod['pos'], '✓' if base['pos'] == mod['pos'] else '✗'))
    if base['ins']:
        print('  指令数       : 基线 %d -> 补丁 %d  (省 %.1f%%)'
              % (base['ins'], mod['ins'],
                 (1 - mod['ins'] / float(base['ins'])) * 100))
    print('  空转次数     : 基线 %d -> 补丁 %d  (省 %.1f%%)'
          % (base['nop'], mod['nop'],
             (1 - mod['nop'] / float(base['nop'])) * 100 if base['nop'] else 0))

    print('\nRESULT base_seq=%s patch_seq=%s reached=%s/%s'
          % (''.join('%X' % s for s in base['seq']),
             ''.join('%X' % s for s in mod['seq']),
             base['reached'], mod['reached']))


if __name__ == '__main__':
    main()
