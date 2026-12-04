#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""t_ignite5.py — 带 1ms 时基的完整点火: 注入 SysTick, 让上层光圈状态机走完初始化序列

本次新增的关键认知 (全部【反汇编】确认, 见 pyldis.py 输出):
  向量表 0x08004200:
    vec[15] SysTick = 0x0802E155
    IRQ40   (vec56) = 0x0804CA97   电机状态调度
    IRQ46   (vec62) = 0x08032051   光圈/通信事件
    IRQ60   (vec76) = 0x0802D41B
  0x0802E154  SysTick handler:
      [0x200084F8] += 1                     ← ★ 全局 1ms tick
      if [0x200084FC] != -1: [0x200084FC]+=1
      bl 0x0802E35C                         ← class1 派发器 (16 槽 @0x20007674)
  0x0802E380  class2 派发器 (16 槽 @0x200076F4)  ← 事件驱动, 需单独调

  上层状态机的时间基准 = 0x0802E192 = 读 [0x200084F8]。
  state 3 等 17 tick, state 4 等 ... —— 都以这个 1ms 计数为准。

  此前"上层状态机停在 0x03 不动"的真因: tick 恒为 0, 时间永不流逝。
  这不是固件问题, 是我没给时基。

用法: python t_ignite5.py [fw.bin] [max_tick]
"""
import struct
import sys
import lens_sim as L
from unicorn import *
from unicorn.arm_const import *

FW = sys.argv[1] if len(sys.argv) > 1 else 'fw_F051_ver03.bin'
MAXT = int(sys.argv[2]) if len(sys.argv) > 2 else 400

SAFE = 0x0802E41C
UPPER = 0x20007E70
PHASE = 0x20008577
SM3 = 0x200083EC
TICK = 0x200084F8

SYSTICK = 0x0802E154
DISP1 = 0x0802E35C
DISP2 = 0x0802E380
SM3FN = 0x0803383A

sim = L.LensSim(FW, verbose=False, inject_iris=False)
uc = sim.uc
REGSAVE = [UC_ARM_REG_R4, UC_ARM_REG_R5, UC_ARM_REG_R6, UC_ARM_REG_R7,
           UC_ARM_REG_R8, UC_ARM_REG_R9, UC_ARM_REG_R10, UC_ARM_REG_R11,
           UC_ARM_REG_R12, UC_ARM_REG_LR, UC_ARM_REG_XPSR]

CNT = {}
STOP = [False]

WATCH = [
    (SYSTICK, 'systick'),
    (DISP1, 'class1'),
    (DISP2, 'class2'),
    (SM3FN, 'sm3'),
    (0x08033776, 'start_iris'),
    (0x08034EFA, 'iris_evt'),
    (0x08034ED0, 'iris_start'),
    (0x08039E02, 'iris_cmd'),
    (0x08039F0A, 'upper_sm'),
    (0x0803FB4C, 'c1_slot13'),
    (0x0802E950, 'c1_slot15'),
    (0x0804970A, 'executor'),
    (0x08049444, 'motor_task'),
    (0x0804CA96, 'irq40'),
]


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
    keep = {r: uc.reg_read(r) for r in REGSAVE}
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
    for r, v in keep.items():
        uc.reg_write(r, v)
    return ok, ret


def main():
    for a, _ in WATCH:
        CNT.setdefault(a, 0)
        uc.hook_add(UC_HOOK_CODE, on_code, begin=a, end=a)

    uc.reg_write(UC_ARM_REG_MSP, struct.unpack('<I', sim.fw[0:4])[0])
    uc.reg_write(UC_ARM_REG_PC, 0x08003450)
    uc.reg_write(UC_ARM_REG_XPSR, 0)
    if not to_safe():
        print('boot 失败')
        return
    print('boot ok, PC=%08X' % uc.reg_read(UC_ARM_REG_PC))

    # 绑定假设备
    uc.mem_write(0x20001DE0, struct.pack('<I', 1))
    obj = bytearray(0x20)
    struct.pack_into('<H', obj, 0x04, 0x1000)
    struct.pack_into('<H', obj, 0x06, 0x1000)
    struct.pack_into('<H', obj, 0x0E, 7)
    uc.mem_write(0x20001E80, bytes(obj))
    call(0x0803BED6, (0x20001E80,))

    print('初始: tick=%d 阶段=%d 三态机=%d 上层=0x%02X'
          % (rd(TICK), rd(PHASE, 1), rd(SM3), rd(UPPER + 4, 1)))

    # 让 iris 命令三态机会推进: 阶段码 6
    wr(PHASE, 6, 1)
    wr(SM3, 0)

    print()
    print('%-5s %-6s %-6s %-6s %-6s %s' %
          ('tick', 'phase', 'sm3', 'upper', 'c1/c2', '迁移'))
    seq = []
    last = rd(UPPER + 4, 1)
    stalls = 0
    for t in range(MAXT):
        # 1) 注入 1ms 时基
        call(SYSTICK, (), limit=300)
        # 2) 事件派发 (class2)
        call(DISP2, (), limit=300)
        # 3) iris 命令三态机
        if rd(SM3) != 3:
            call(SM3FN + 1, (), limit=600)
        # 阶段码被固件回退就重新喂 6 (模拟主机持续下发命令)
        if rd(PHASE, 1) != 6:
            wr(PHASE, 6, 1)
        cur = rd(UPPER + 4, 1)
        if cur != last:
            seq.append((t, cur))
            print('%-5d %-6d %-6d 0x%02X   %d/%d     ← 0x%02X -> 0x%02X'
                  % (t, rd(PHASE, 1), rd(SM3), cur,
                     CNT[SYSTICK], CNT[DISP2], last, cur))
            last = cur
            stalls = 0
        else:
            stalls += 1
        if cur == 0xFF:
            print('*** 到达 0xFF (空闲态), 初始化序列走完 ***')
            break
        if stalls > 60:
            print('在第 %d tick 停滞, 上层=0x%02X sm3=%d phase=%d'
                  % (t, cur, rd(SM3), rd(PHASE, 1)))
            break

    print()
    print('迁移序列: %s' % (', '.join('0x%02X' % b for _, b in seq) or '无'))
    print('终态 0x%02X   tick=%d' % (rd(UPPER + 4, 1), rd(TICK)))
    print()
    print('=== 计数 ===')
    for a, nm in WATCH:
        print('  %-11s %d' % (nm, CNT[a]))


if __name__ == '__main__':
    main()
