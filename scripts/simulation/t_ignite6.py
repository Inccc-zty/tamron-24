#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""t_ignite6.py — 双层闭环: 上层光圈状态机 ↔ 电机命令状态机 (握手点 0x200073DC+0x12)

已知 (全部【反汇编】/【实证】):
  上层 state 0x0A 的门: [r6+0x12] == 1, r6 = 0x200073DC (电机控制块)
  电机状态机 0x0804959A 的 state 8 里: [+0x08] = [+0x0C] = 0x200073DC
  → 0x200073DC 就是两层之间的共享控制块, +0x12 = "动作完成" 标志

本脚本每 tick 同时推进: SysTick(1ms) + class2 派发 + iris 三态机 + 电机状态机,
并挂钩子记录 0x200073DC+0x12 的每一次写入 (定位是谁置 1)。

用法: python t_ignite6.py [fw.bin] [max_tick]
"""
import struct
import sys
import lens_sim as L
from unicorn import *
from unicorn.arm_const import *

FW = sys.argv[1] if len(sys.argv) > 1 else 'fw_F051_ver03.bin'
MAXT = int(sys.argv[2]) if len(sys.argv) > 2 else 300

SAFE = 0x0802E41C
UPPER = 0x20007E70
PHASE = 0x20008577
SM3 = 0x200083EC
TICK = 0x200084F8
MOTOR = 0x200073DC

SYSTICK, DISP2, SM3FN = 0x0802E154, 0x0802E380, 0x0803383A
CMDSM = 0x0804959A      # 电机命令状态机

sim = L.LensSim(FW, verbose=False, inject_iris=False)
uc = sim.uc
REGSAVE = [UC_ARM_REG_R4, UC_ARM_REG_R5, UC_ARM_REG_R6, UC_ARM_REG_R7,
           UC_ARM_REG_R8, UC_ARM_REG_R9, UC_ARM_REG_R10, UC_ARM_REG_R11,
           UC_ARM_REG_R12, UC_ARM_REG_LR, UC_ARM_REG_XPSR]
STOP = [False]
CNT = {}


def rd(addr, n=4):
    try:
        return int.from_bytes(uc.mem_read(addr, n), 'little')
    except UcError:
        return -1


def wr(addr, val, n=4):
    uc.mem_write(addr, val.to_bytes(n, 'little'))


def on_code(u, addr, size, user):
    if addr in CNT:
        CNT[addr] += 1
    if addr == SAFE:
        STOP[0] = True
        u.emu_stop()


WRITES = []


def on_write(u, access, addr, size, value, user):
    if len(WRITES) < 30:
        WRITES.append((u.reg_read(UC_ARM_REG_PC), addr, size, value,
                       u.reg_read(UC_ARM_REG_LR)))


def step(n=2000):
    STOP[0] = False
    pc = uc.reg_read(UC_ARM_REG_PC)
    try:
        uc.emu_start(pc | 1, 0, 0, n)
    except UcError as e:
        if e.errno not in (UC_ERR_READ_UNMAPPED, UC_ERR_WRITE_UNMAPPED,
                           UC_ERR_FETCH_UNMAPPED):
            return False
    sim.cycles += n
    if uc.reg_read(UC_ARM_REG_PC) == 0x08049782:
        wr(0x200082D0 + 7, 0, 1)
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


def call(addr, args=(), limit=800):
    """带寄存器 + 栈指针保护的手工调用

    踩坑: 在 SAFE 处 emu_stop 时被调函数的栈帧还没 pop, 每调一次泄漏一帧,
    跑几十轮就到 0x1FFFF000 以下, 后续所有观测全被污染。
    """
    keep = {r: uc.reg_read(r) for r in REGSAVE}
    sp = uc.reg_read(UC_ARM_REG_SP)
    for i, v in enumerate(args):
        uc.reg_write(UC_ARM_REG_R0 + i, v)
    ret, ok = -1, False
    uc.reg_write(UC_ARM_REG_LR, SAFE | 1)
    uc.reg_write(UC_ARM_REG_PC, addr | 1)
    for _ in range(limit):
        STOP[0] = False
        if not step(1200):
            break
        if STOP[0]:
            ret = uc.reg_read(UC_ARM_REG_R0)
            ok = True
            break
    uc.reg_write(UC_ARM_REG_SP, sp)      # ★ 收回泄漏的栈帧
    for r, v in keep.items():
        uc.reg_write(r, v)
    return ok, ret


def main():
    watch = [SYSTICK, DISP2, SM3FN, CMDSM, 0x08039E02, 0x08039F0A,
             0x0804970A, 0x08049444, 0x0804CA96]
    for a in watch:
        CNT.setdefault(a, 0)
        uc.hook_add(UC_HOOK_CODE, on_code, begin=a, end=a)
    uc.hook_add(UC_HOOK_MEM_WRITE, on_write,
                begin=MOTOR + 0x10, end=MOTOR + 0x14)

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

    # 电机控制块初值 (真实固件在这里有目标位置等)
    wr(MOTOR + 0x14, 0)      # 位置无效 -> 目标 0xFFFF
    wr(MOTOR + 0x18, 0)
    wr(MOTOR + 0x50, 1)      # 状态 1 = 收到"移动"请求
    wr(MOTOR + 0x10, 10)     # 节流

    wr(PHASE, 6, 1)
    wr(SM3, 0)

    print('%-5s %-6s %-5s %-5s %-6s %s' %
          ('tick', 'upper', 'sm3', 'mst', 'm+12', '事件'))
    last = rd(UPPER + 4, 1)
    seq = []
    for t in range(MAXT):
        call(SYSTICK, (), limit=250)
        call(DISP2, (), limit=250)
        if rd(SM3) != 3:
            call(SM3FN + 1, (), limit=500)
        # 电机状态机: 只有上层在等它时才推
        mst = rd(MOTOR + 0x50, 1)
        if rd(UPPER + 4, 1) == 0x0A and mst not in (0xB,):
            call(CMDSM, (), limit=600)
            # 状态机内部的 [+0x3C] 沉淀: 用 tick 把它递减 (真机由别的任务做, 见 H0b)
            c3c = struct.unpack('<i', uc.mem_read(MOTOR + 0x3C, 4))[0]
            if c3c > 0:
                wr(MOTOR + 0x3C, c3c - 1)
        if rd(PHASE, 1) != 6:
            wr(PHASE, 6, 1)
        cur = rd(UPPER + 4, 1)
        ev = ''
        if cur != last:
            seq.append(cur)
            ev = '0x%02X -> 0x%02X' % (last, cur)
            last = cur
        if ev or t % 20 == 0:
            print('%-5d 0x%02X   %-5d 0x%02X  %-6d %s'
                  % (t, cur, rd(SM3), rd(MOTOR + 0x50, 1),
                     rd(MOTOR + 0x12, 1), ev))
        if cur == 0xFF:
            print('*** 初始化序列走完 ***')
            break

    print()
    print('上层迁移: %s' % (', '.join('0x%02X' % s for s in seq) or '无'))
    print('终态 0x%02X  tick=%d  电机态=0x%02X  m+12=%d'
          % (rd(UPPER + 4, 1), rd(TICK), rd(MOTOR + 0x50, 1), rd(MOTOR + 0x12, 1)))
    print()
    print('=== 0x200073DC+0x10..0x14 写入记录 ===')
    for pc, a, sz, v, lr in WRITES:
        print('  PC=%08X 写 %08X size=%d val=%d  LR=%08X' % (pc, a, sz, v, lr))
    if not WRITES:
        print('  (无写入 — 说明没人置这个标志)')
    print()
    print('=== 计数 ===')
    names = {SYSTICK: 'systick', DISP2: 'class2', SM3FN: 'sm3', CMDSM: 'cmd_sm',
             0x08039E02: 'iris_cmd', 0x08039F0A: 'upper_sm',
             0x0804970A: 'executor', 0x08049444: 'motor_task', 0x0804CA96: 'irq40'}
    for a, nm in names.items():
        print('  %-11s %d' % (nm, CNT[a]))


if __name__ == '__main__':
    main()
