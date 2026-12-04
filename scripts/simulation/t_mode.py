#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""t_mode.py — 模式位 [0x20006DD4+0x10] 实验: 固件写不写它? 置 1 会快多少?

【背景】
  0x0803A678 限幅函数里:
      ldrsh r1, [0x20006DD4+0x10] ; cmp r1,#1 ; bne 0x0803A6AC
      模式==1: 步数 = 960*(传入/6)/12500, 上限 5
      模式!=1: 步数 = 960*传入/12500,     上限 35
  => 模式位 == 1 时限幅从 35 降到 5, 迭代次数少 7 倍

【本脚本回答两个问题】
  Q1 完整跑一次光圈动作, 固件自己会不会写这个模式位?
  Q2 如果强制置 1, 总 tick 变化多少? (验证"快模式"是否真实存在)

用法: python t_mode.py [fw.bin] [max_tick]
"""
import struct
import sys
import lens_sim as L
from unicorn import *
from unicorn.arm_const import *

FW = sys.argv[1] if len(sys.argv) > 1 else 'fw_F051_ver03.bin'
MAXT = int(sys.argv[2]) if len(sys.argv) > 2 else 900
FORCE_MODE = (len(sys.argv) > 3 and sys.argv[3] == 'force1')
TGT = int(sys.argv[3], 0) if len(sys.argv) > 3 else None   # 数字=设目标位置

SAFE = 0x0802E41C
UPPER, PHASE, SM3, TICK = 0x20007E70, 0x20008577, 0x200083EC, 0x200084F8
ST, POS, LENS, CMD = 0x20007874, 0x200073DC, 0x20007A14, 0x20008098
APER = 0x20006DD4          # 光圈状态块
MODE = APER + 0x10         # ★ 模式位 (16位)
CMDBYTE = 0x200082D0 + 7
SYSTICK, DISP2, SM3FN, CMDSM = 0x0802E154, 0x0802E380, 0x0803383A, 0x0804959A
EXEC, EXEC_RET = 0x0804970A, 0x080497C8

sim = L.LensSim(FW, verbose=False, inject_iris=False)
uc = sim.uc
REGSAVE = [UC_ARM_REG_R4, UC_ARM_REG_R5, UC_ARM_REG_R6, UC_ARM_REG_R7,
           UC_ARM_REG_R8, UC_ARM_REG_R9, UC_ARM_REG_R10, UC_ARM_REG_R11,
           UC_ARM_REG_R12, UC_ARM_REG_LR, UC_ARM_REG_XPSR]
STOP = [False]
MODEW = []                 # 模式位写入记录
STEPS = []                 # 步数记录


def rd(a, n=4):
    try:
        return int.from_bytes(uc.mem_read(a, n), 'little')
    except UcError:
        return -1


def wr(a, v, n=4):
    uc.mem_write(a, v.to_bytes(n, 'little'))


def on_modew(u, access, addr, size, value, user):
    if len(MODEW) < 40:
        MODEW.append((u.reg_read(UC_ARM_REG_PC), value))


PROBE = []
CALLERS = []


def on_entry(u, addr, size, user):
    if len(CALLERS) < 8:
        CALLERS.append(u.reg_read(UC_ARM_REG_LR))


def on_probe(u, addr, size, user):
    """hook 0x08039A16: 打印 r1 和 [r1+0x20]"""
    if len(PROBE) < 12:
        r1 = u.reg_read(UC_ARM_REG_R1)
        try:
            tgt = int.from_bytes(u.mem_read(r1 + 0x20, 2), 'little')
        except Exception:
            tgt = -1
        PROBE.append((r1, tgt))


def on_code(u, addr, size, user):
    if addr == 0x08049782:
        u.mem_write(CMDBYTE, b'\x00')
    elif addr == 0x0804979E:
        wr(TICK, (rd(TICK) + 1) & 0xFFFFFFFF)
    elif addr == 0x080496A2:
        wr(POS, rd(LENS + 0x26, 2))
    elif addr == 0x080496BC:
        wr(POS, rd(LENS + 0x24, 2))
    elif addr == EXEC_RET:
        tgt, pos = rd(CMD + 0x0A, 2), rd(POS)
        if pos == tgt:
            wr(POS + 0x12, 2, 1)
        else:
            PEND['moved'] = True
    if addr == SAFE:
        STOP[0] = True
        u.emu_stop()


PEND = {'moved': False}
WAIT_ST = {0x0A, 0x12, 0x1A}


def motor_model():
    if not PEND['moved']:
        return
    tgt = rd(CMD + 0x0A, 2)
    if tgt in (0, 0xFFFF) or tgt < 0:
        return
    pos = rd(POS)
    if pos != tgt:
        pos = min(pos + 1000, tgt) if pos < tgt else max(pos - 1000, tgt)
        wr(POS, pos & 0xFFFFFFFF)
    if rd(POS) == tgt and rd(ST + 0x50, 1) == 0x0B:
        wr(POS + 0x12, 1, 1)
        PEND['moved'] = False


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
    uc.hook_add(UC_HOOK_MEM_WRITE, on_modew, begin=MODE, end=MODE + 3)
    uc.hook_add(UC_HOOK_CODE, on_probe, begin=0x08039A16, end=0x08039A16)
    uc.hook_add(UC_HOOK_CODE, on_entry, begin=0x08039A00, end=0x08039A00)
    for a in (0x08049782, 0x0804979E, 0x080496A2, 0x080496BC, EXEC_RET):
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

    print('模式位 [0x%08X] 初值 = %d' % (MODE, rd(MODE, 2)))
    print('目标字段 [0x%08X+0x20] 初值 = %d' % (0x20002780, rd(0x20002780+0x20, 2)))
    if isinstance(TGT, int) and TGT >= 0:
        wr(0x20002780 + 0x20, TGT, 2)
        print('>>> 已把目标字段设为 %d (模拟真机中间档位)' % TGT)
    if FORCE_MODE:
        wr(MODE, 1, 2)
        print('>>> 已强制置 1 (测试快模式)')
    print()

    seq = []
    last = rd(UPPER + 4, 1)
    last_step = None
    for t in range(MAXT):
        if isinstance(TGT, int) and TGT >= 0:
            wr(0x20002780 + 0x20, TGT, 2)     # 每 tick 维持 (固件可能清它)
        if FORCE_MODE and rd(MODE, 2) != 1:
            wr(MODE, 1, 2)
        motor_model()
        call(SYSTICK, (), limit=300)
        call(DISP2, (), limit=300)
        if rd(SM3) != 3:
            call(SM3FN + 1, (), limit=800)
        if rd(ST + 0x50, 1) == 0x0B:
            wr(ST + 0x38, 0, 1)
            wr(ST + 0x50, 0)
        cur = rd(UPPER + 4, 1)
        if cur in WAIT_ST and rd(POS + 0x12, 1) == 0 and not PEND['moved']:
            pos, tgt = rd(POS), rd(CMD + 0x0A, 2)
            if pos == tgt:
                wr(POS + 0x12, 2 if cur == 0x12 else 1, 1)
            elif tgt not in (0, 0xFFFF):
                PEND['moved'] = True
        if rd(ST + 0x50, 1) != 0:
            call(CMDSM, (), limit=2500)
            c3c = struct.unpack('<i', uc.mem_read(ST + 0x3C, 4))[0]
            if c3c > 0:
                wr(ST + 0x3C, c3c - 1)
        if rd(PHASE, 1) != 6:
            wr(PHASE, 6, 1)
        # 记录限幅后的步数
        stp = rd(APER + 0xBC)
        if stp != last_step:
            STEPS.append((t, stp))
            last_step = stp
        cur = rd(UPPER + 4, 1)
        if cur != last:
            seq.append(cur)
            last = cur
        if cur == 0x1D:
            break

    print('上层终态 0x%02X, 序列 %d 段, tick=%d' % (rd(UPPER + 4, 1), len(seq), rd(TICK)))
    print('模式位终值 = %d   目标字段 = %d' % (rd(MODE, 2), rd(0x20002780+0x20, 2)))
    print('限幅后步数变化: %s' % (', '.join('%d:%d' % s for s in STEPS[:12]) or '无'))
    print()
    print('=== 模式位被写的记录 (%d 次) ===' % len(MODEW))
    for pc, v in MODEW[:15]:
        print('  PC=%08X  写入值=%d' % (pc, v))
    if not MODEW:
        print('  (固件自己从未写过这个模式位)')
    print()
    print('=== 0x08039A00 的调用者 (LR) ===')
    for lr in CALLERS:
        print('  LR=%08X' % lr)
    print()
    print('=== 0x08039A16 探针 (r1 结构, [r1+0x20] 目标) ===')
    for r1, tgt in PROBE:
        print('  r1=%08X  [r1+0x20]=%d (0x%04X)  => 模式位应为 %s'
              % (r1, tgt, tgt, '1(快)' if tgt in (0, 0xFFFF) else '0(慢)'))
    print()
    print('RESULT final=%d tick=%d mode=%d modew=%d'
          % (rd(UPPER + 4, 1), rd(TICK), rd(MODE, 2), len(MODEW)))


if __name__ == '__main__':
    main()
