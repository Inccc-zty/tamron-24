#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""t_diag.py — 诊断电机状态机为什么卡在 state 1 (执行器返回值/忙标志)"""
import struct
import sys
import lens_sim as L
from unicorn import *
from unicorn.arm_const import *

FW = sys.argv[1] if len(sys.argv) > 1 else 'fw_F051_ver03.bin'
SAFE = 0x0802E41C
UPPER, PHASE, SM3, TICK = 0x20007E70, 0x20008577, 0x200083EC, 0x200084F8
MOTOR, LENS = 0x20007874, 0x20007A14   # ST=状态机控制块 (0x0804959C ldr r7)
SYSTICK, DISP2, SM3FN, CMDSM = 0x0802E154, 0x0802E380, 0x0803383A, 0x0804959A
EXEC = 0x0804970A

sim = L.LensSim(FW, verbose=False, inject_iris=False)
uc = sim.uc
REGSAVE = [UC_ARM_REG_R4, UC_ARM_REG_R5, UC_ARM_REG_R6, UC_ARM_REG_R7,
           UC_ARM_REG_R8, UC_ARM_REG_R9, UC_ARM_REG_R10, UC_ARM_REG_R11,
           UC_ARM_REG_R12, UC_ARM_REG_LR, UC_ARM_REG_XPSR]
STOP = [False]
LOG = []


def rd(a, n=4):
    try:
        return int.from_bytes(uc.mem_read(a, n), 'little')
    except UcError:
        return -1


def wr(a, v, n=4):
    uc.mem_write(a, v.to_bytes(n, 'little'))


def on_code(u, addr, size, user):
    if addr == EXEC and len(LOG) < 10:
        LOG.append(('EXEC入口', u.reg_read(UC_ARM_REG_R0), u.reg_read(UC_ARM_REG_R1),
                    u.reg_read(UC_ARM_REG_R2), rd(MOTOR + 0x38, 1),
                    rd(LENS + 0x24, 2), rd(LENS + 0x26, 2), rd(POSOBJ)))
    if addr == 0x08049782:
        u.mem_write(0x200082D0 + 7, b'\x00')
    if addr == 0x0804979E:
        u.mem_write(TICK, struct.pack('<I', (rd(TICK) + 1) & 0xFFFFFFFF))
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


uc.hook_add(UC_HOOK_CODE, on_code, begin=EXEC, end=EXEC)
uc.hook_add(UC_HOOK_CODE, on_code, begin=0x08049782, end=0x08049782)
uc.hook_add(UC_HOOK_CODE, on_code, begin=0x0804979E, end=0x0804979E)
uc.hook_add(UC_HOOK_CODE, on_code, begin=SAFE, end=SAFE)

uc.reg_write(UC_ARM_REG_MSP, struct.unpack('<I', sim.fw[0:4])[0])
uc.reg_write(UC_ARM_REG_PC, 0x08003450)
uc.reg_write(UC_ARM_REG_XPSR, 0)
assert to_safe()
uc.mem_write(0x20001DE0, struct.pack('<I', 1))
obj = bytearray(0x20)
struct.pack_into('<H', obj, 0x04, 0x1000)
struct.pack_into('<H', obj, 0x06, 0x1000)
struct.pack_into('<H', obj, 0x0E, 7)
uc.mem_write(0x20001E80, bytes(obj))
call(0x0803BED6, (0x20001E80,))

wr(MOTOR + 0x14, 1)
wr(MOTOR + 0x18, 0)
wr(MOTOR + 0x50, 1)
wr(MOTOR + 0x10, 10)
POSOBJ = 0x200073DC

print('直接单独调电机状态机 5 次 (不经上层):')
for k in range(5):
    pre = (rd(MOTOR + 0x50, 1), rd(MOTOR + 0x38, 1), rd(MOTOR + 0x3C),
           rd(MOTOR + 0x14), rd(MOTOR))
    ok, ret = call(CMDSM)
    post = (rd(MOTOR + 0x50, 1), rd(MOTOR + 0x38, 1), rd(MOTOR + 0x3C),
            rd(MOTOR + 0x14), rd(MOTOR))
    print('  #%d ok=%-5s ret=%-3d  state %d->%d  busy %d->%d  3c %d->%d  pos %d'
          % (k, ok, ret, pre[0], post[0], pre[1], post[1], pre[2], post[2],
             post[4] & 0xFFFF))

print()
print('执行器入口记录:')
for e in LOG:
    print('  %s r0=%d r1=%d r2=%d  busy=%d  lm24=%d lm26=%d pos=%d'
          % (e[0], e[1], e[2], e[3], e[4], e[5], e[6], e[7] & 0xFFFF))
print()
print('各状态检查:')
print('  [MOTOR+0x50] state = %d' % rd(MOTOR + 0x50, 1))
print('  [MOTOR+0x38] busy  = %d' % rd(MOTOR + 0x38, 1))
print('  [MOTOR+0x3C] c3c   = %d' % rd(MOTOR + 0x3C))
print('  [MOTOR+0x14] pos14 = %d' % rd(MOTOR + 0x14))
print('  [MOTOR+0x18] pos18 = %08X' % rd(MOTOR + 0x18))
print('  [POSOBJ]    pos    = %d' % rd(POSOBJ))
print('  [POSOBJ+0x12] done = %d' % rd(POSOBJ + 0x12, 1))
print('  [LENS+0x20..0x27]  = %d %d %d %d'
      % (rd(LENS + 0x20, 2), rd(LENS + 0x22, 2), rd(LENS + 0x24, 2), rd(LENS + 0x26, 2)))
