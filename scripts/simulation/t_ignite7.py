#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""t_ignite7.py — 完整闭环点火: 1ms 时基 + 硬件侧自旋应答 + 最小电机位置模型

【重大认知】本脚本把此前所有"卡死"归结成一件事:
  固件里所有的等待, 都是在等**硬件**。仿真器此前只当 CPU, 没当硬件, 所以全卡住。
  这四个自旋点就是全部硬件接口, 逐个补上应答即可:

  0x08049782  ldrb r0,[0x200082D0+7]; cmp #0; bne self
              → 等命令包发送完成。应答: 把该字节清 0。
  0x0804979E  bl tick; ...; cmp r7,#3; blo self
              → 等 3 个 tick 流逝 (执行器沉淀, 就是 v2 补丁改的 cmd r7,#3)。
              应答: tick += 1。
  0x080496A2  等 [0x200073DC] >= [0x20007A14+0x26]
  0x080496BC  等 [0x20007A14+0x24] >= [0x200073DC]
              → 等电机真实位置到位。应答: 让位置朝目标步进。
  0x0802D7C8  等异步引擎 bit31 清零 (lens_sim 已修)

  0x200073DC = 电机控制块: +0x00 当前步数 / +0x12 动作完成标志
  0x20007A14 = 镜头状态块: +0x20/+0x22 软限位, +0x24/+0x26 到位判据

用法: python t_ignite7.py [fw.bin] [max_tick]
"""
import struct
import sys
import lens_sim as L
from unicorn import *
from unicorn.arm_const import *

FW = sys.argv[1] if len(sys.argv) > 1 else 'fw_F051_ver03.bin'
MAXT = int(sys.argv[2]) if len(sys.argv) > 2 else 600

SAFE = 0x0802E41C
UPPER = 0x20007E70
PHASE = 0x20008577
SM3 = 0x200083EC
TICK = 0x200084F8
ST = 0x20007874        # 电机状态机控制块 (0x0804959C: ldr r7,=0x20007874)
POS = 0x200073DC       # 电机位置对象: +0x00 当前步数, +0x12 动作完成标志
LENS = 0x20007A14      # 镜头状态块: +0x20/+0x22 软限位, +0x24/+0x26 到位判据
CMDBYTE = 0x200082D0 + 7

SYSTICK, DISP2, SM3FN, CMDSM = 0x0802E154, 0x0802E380, 0x0803383A, 0x0804959A

SPIN_CMDDONE = 0x08049782
SPIN_TICK3 = 0x0804979E
SPIN_POS_HI = 0x080496A2     # 等 pos >= [+0x26]
SPIN_POS_LO = 0x080496BC     # 等 [+0x24] >= pos

sim = L.LensSim(FW, verbose=False, inject_iris=False)
uc = sim.uc
REGSAVE = [UC_ARM_REG_R4, UC_ARM_REG_R5, UC_ARM_REG_R6, UC_ARM_REG_R7,
           UC_ARM_REG_R8, UC_ARM_REG_R9, UC_ARM_REG_R10, UC_ARM_REG_R11,
           UC_ARM_REG_R12, UC_ARM_REG_LR, UC_ARM_REG_XPSR]
STOP = [False]
CNT = {}
SPINHIT = {}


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
    # ---- 硬件侧应答 ----
    if addr == SPIN_CMDDONE:
        SPINHIT[addr] = SPINHIT.get(addr, 0) + 1
        u.mem_write(CMDBYTE, b'\x00')
    elif addr == SPIN_TICK3:
        SPINHIT[addr] = SPINHIT.get(addr, 0) + 1
        t = rd(TICK)
        u.mem_write(TICK, struct.pack('<I', (t + 1) & 0xFFFFFFFF))
    elif addr in (SPIN_POS_HI, SPIN_POS_LO):
        SPINHIT[addr] = SPINHIT.get(addr, 0) + 1
        pos = rd(POS)
        lim_hi = rd(LENS + 0x26, 2)
        lim_lo = rd(LENS + 0x24, 2)
        tgt = lim_hi if addr == SPIN_POS_HI else lim_lo
        # 最小电机模型: 每拍走 1 步, 朝目标移动
        if pos < tgt:
            pos += 1
        elif pos > tgt:
            pos -= 1
        u.mem_write(POS, struct.pack('<I', pos & 0xFFFFFFFF))
    if addr == SAFE:
        STOP[0] = True
        u.emu_stop()


WRITES = []


def on_write(u, access, addr, size, value, user):
    if len(WRITES) < 20:
        WRITES.append((u.reg_read(UC_ARM_REG_PC), addr, size, value))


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


def call(addr, args=(), limit=4000):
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
    uc.reg_write(UC_ARM_REG_SP, sp)
    for r, v in keep.items():
        uc.reg_write(r, v)
    return ok, ret


def main():
    for a in (SYSTICK, DISP2, SM3FN, CMDSM, 0x08039E02, 0x08039F0A,
              0x0804970A, 0x08049444, 0x0804CA96):
        CNT.setdefault(a, 0)
        uc.hook_add(UC_HOOK_CODE, on_code, begin=a, end=a)
    for a in (SPIN_CMDDONE, SPIN_TICK3, SPIN_POS_HI, SPIN_POS_LO):
        SPINHIT.setdefault(a, 0)
        uc.hook_add(UC_HOOK_CODE, on_code, begin=a, end=a)
    uc.hook_add(UC_HOOK_CODE, on_code, begin=SAFE, end=SAFE)
    uc.hook_add(UC_HOOK_MEM_WRITE, on_write,
                begin=POS + 0x12, end=POS + 0x13)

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

    print('镜头状态块 0x20007A14:')
    for off in (0x20, 0x22, 0x24, 0x26):
        print('   +%02X = %d' % (off, rd(LENS + off, 2)))
    print('电机状态块 0x20007874 / 位置对象 0x200073DC: pos=%d' % rd(POS))

    # 电机状态机初值: 状态 1, 目标位置有效
    wr(ST + 0x14, 1)
    wr(ST + 0x18, 0)
    wr(ST + 0x50, 1)
    wr(ST + 0x10, 10)
    wr(PHASE, 6, 1)
    wr(SM3, 0)

    print()
    print('%-5s %-6s %-5s %-6s %-6s %s'
          % ('tick', 'upper', 'sm3', 'motor', 'pos', '事件'))
    last = rd(UPPER + 4, 1)
    seq = []
    for t in range(MAXT):
        call(SYSTICK, (), limit=300)
        call(DISP2, (), limit=300)
        if rd(SM3) != 3:
            call(SM3FN + 1, (), limit=800)
        ucur = rd(UPPER + 4, 1)
        if ucur == 0x0A:
            call(CMDSM, (), limit=2500)
            c3c = struct.unpack('<i', uc.mem_read(ST + 0x3C, 4))[0]
            if c3c > 0:
                wr(ST + 0x3C, c3c - 1)
        if rd(PHASE, 1) != 6:
            wr(PHASE, 6, 1)
        cur = rd(UPPER + 4, 1)
        ev = ''
        if cur != last:
            seq.append(cur)
            ev = '0x%02X -> 0x%02X' % (last, cur)
            last = cur
        if ev or t % 30 == 0:
            print('%-5d 0x%02X   %-5d 0x%02X  %-6d %s'
                  % (t, cur, rd(SM3), rd(ST + 0x50, 1),
                     rd(POS) & 0xFFFF, ev))
        if cur == 0xFF:
            print('*** 初始化序列走完 (0xFF) ***')
            break

    print()
    print('上层迁移: %s' % (', '.join('0x%02X' % s for s in seq) or '无'))
    print('终态 0x%02X  电机态 0x%02X  m+12=%d  tick=%d'
          % (rd(UPPER + 4, 1), rd(ST + 0x50, 1), rd(POS + 0x12, 1), rd(TICK)))
    print()
    print('自旋点命中:', {('%08X' % k): v for k, v in SPINHIT.items()})
    print('m+0x12 写入:', [('PC=%08X' % p, 'v=%d' % v) for p, a, s, v in WRITES[:6]] or '无')
    print()
    print('=== 计数 ===')
    names = {SYSTICK: 'systick', DISP2: 'class2', SM3FN: 'sm3', CMDSM: 'cmd_sm',
             0x08039E02: 'iris_cmd', 0x08039F0A: 'upper_sm',
             0x0804970A: 'executor', 0x08049444: 'motor_task', 0x0804CA96: 'irq40'}
    for a, nm in names.items():
        print('  %-11s %d' % (nm, CNT[a]))


if __name__ == '__main__':
    main()
