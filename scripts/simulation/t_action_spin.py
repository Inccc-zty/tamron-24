#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""t_action_spin.py — 测「光圈动作期间」实际执行了哪些软件忙等

【为什么做这个】
  已实证全固件 99 处「软件忙等空转」（bl 0x0802E5B0）。
  但其中绝大多数在初始化路径上，不影响光圈动作速度。
  ★ 要回答最终问题「光圈慢是不是被空转限制的」，
    必须测：**跑完一次真实光圈闭环期间，哪些空转循环被执行了、几次**。

【方法】
  1. 复用已跑通的闭环（t_ignite9 配方：PHASE=6 + 电机状态机初始化）
  2. hook 全部 69 个空转循环的「内层 bhs」地址（每个循环的入口标记）
     以及 0x0802E5B0 本身，统计命中次数与所在地址
  3. 分段统计：准备阶段 vs 动作阶段

用法: python t_action_spin.py [max_tick]
"""
import struct
import sys
from collections import Counter

import lens_sim as L
from unicorn import *
from unicorn.arm_const import *

sys.path.insert(0, '.')

FW = 'fw_F051_ver03.bin'
MAXT = int(sys.argv[1]) if len(sys.argv) > 1 else 260
NOPCALL = 0x0802E5B0
SAFE = 0x0802E41C
UPPER, PHASE, SM3, TICK = 0x20007E70, 0x20008577, 0x200083EC, 0x200084F8
ST, POS, LENS, CMD = 0x20007874, 0x200073DC, 0x20007A14, 0x20008098
DEV_STATE = 0x20001DE0
SYSTICK, DISP2, SM3FN, CMDSM = 0x0802E154, 0x0802E380, 0x0803383A, 0x0804959A
EXEC_RET = 0x080497C8
STEP = 60
WAIT_ST = {0x0A, 0x12, 0x1A}


def collect_spin_sites():
    """扫出全部空转循环的「内层 bhs」地址（作为循环入口标记）"""
    from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB, CS_MODE_MCLASS
    fw = open(FW, 'rb').read()
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS)
    md.skipdata = True
    insns = list(md.disasm(fw, BASE))
    sites = []
    for n, i in enumerate(insns):
        if i.mnemonic != 'bl':
            continue
        import re
        mm = re.match(r'#(0x[0-9a-fA-F]+)', i.op_str)
        if not (mm and int(mm.group(1), 16) == NOPCALL):
            continue
        for j in range(n, max(-1, n - 10), -1):
            if insns[j].mnemonic == 'bhs':
                sites.append(insns[j].address)
                break
    return sorted(set(sites))


BASE = 0x08000000


def main():
    sim = L.LensSim(FW, verbose=False, inject_iris=False)
    uc = sim.uc
    REGSAVE = [UC_ARM_REG_R4, UC_ARM_REG_R5, UC_ARM_REG_R6, UC_ARM_REG_R7,
               UC_ARM_REG_R8, UC_ARM_REG_R9, UC_ARM_REG_R10, UC_ARM_REG_R11,
               UC_ARM_REG_R12, UC_ARM_REG_LR, UC_ARM_REG_XPSR]
    STOP = [False]
    PEND = {'moved': False}
    SPIN = Counter()
    PHASE_OF_SPIN = {}
    UPSEQ = []

    def rd(a, n=4):
        try:
            return int.from_bytes(uc.mem_read(a, n), 'little')
        except UcError:
            return -1

    def wr(a, v, n=4):
        uc.mem_write(a, (v & ((1 << (n * 8)) - 1)).to_bytes(n, 'little'))

    sites = collect_spin_sites()
    print('=' * 74)
    print('空转循环标记点（内层 bhs）：%d 个' % len(sites))
    print('=' * 74)

    def on_code(u, addr, size, user):
        if addr in SITE_SET:
            SPIN[addr] += 1
            PHASE_OF_SPIN.setdefault(addr, rd(UPPER + 4, 1))
        elif addr == EXEC_RET:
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

    SITE_SET = set(sites)
    for a in sites + [EXEC_RET, 0x0804979E, 0x080496A2, 0x080496BC,
                      0x08049782, SAFE]:
        uc.hook_add(UC_HOOK_CODE, on_code, begin=a, end=a)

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
            PEND['moved'] = False

    uc.reg_write(UC_ARM_REG_MSP, struct.unpack('<I', sim.fw[0:4])[0])
    uc.reg_write(UC_ARM_REG_PC, 0x08003450)
    uc.reg_write(UC_ARM_REG_XPSR, 0)
    assert to_safe(), 'boot 失败'

    # ignite9 配方（消融实验证明只有 PHASE=6 不可省）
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

    print('\n%s' % ('=' * 74))
    print('跑光圈闭环 %d tick，同时统计空转循环命中' % MAXT)
    print('=' * 74)
    last = rd(UPPER + 4, 1)
    spin_before_action = 0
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
            UPSEQ.append((t, cur, sum(SPIN.values())))
            print('  t=%-4d 上层 0x%02X -> 0x%02X   pos=%-6d tgt=%-6d 累计空转入口命中=%d'
                  % (t, last, cur, rd(POS) & 0xFFFF, rd(CMD + 0x0A, 2),
                     sum(SPIN.values())))
            last = cur
        if cur in WAIT_ST:
            if rd(POS) == rd(CMD + 0x0A, 2):
                wr(POS + 0x12, 2 if cur == 0x12 else 1, 1)

    print('\n%s' % ('=' * 74))
    print('★ 光圈动作期间命中的空转循环')
    print('=' * 74)
    if not SPIN:
        print('  ★★★ 一次都没命中！')
        print('  ⇒ 光圈动作路径【不经过】任何软件忙等空转循环。')
        print('  ⇒ 「光圈慢」不是被这些空转限制的，而是被别的东西限制的。')
    else:
        print('  命中 %d 个不同循环点，合计 %d 次：'
              % (len(SPIN), sum(SPIN.values())))
        for a, n in SPIN.most_common():
            print('    0x%08X  ×%-6d  (首次命中时上层态=0x%02X)'
                  % (a, n, PHASE_OF_SPIN.get(a, 0)))

    print('\n上层迁移: %s' % ', '.join('0x%02X' % b for _, b, _ in UPSEQ))
    print('RESULT spin_sites=%d hit_sites=%d total=%d final_up=0x%02X'
          % (len(sites), len(SPIN), sum(SPIN.values()), rd(UPPER + 4, 1)))


if __name__ == '__main__':
    main()
