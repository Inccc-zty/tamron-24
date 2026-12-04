#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""t_clock.py — 地基校验：一个「拍」到底是多长

背景怀疑：
  我一直假设「状态机被调用 1 次 = 1 ms」，因为 t_smdrive.py 每轮都推一次 tick。
  但反汇编显示状态机 0x0804959A 是通过链表 desc(0x0804E260) 注册的，
  而主循环 0x0802E40E 每转一圈就 blx 一次 node+4。

  如果主循环全速空转（不等待），那「50 拍」可能只是 50 圈主循环，
  远小于 50 ms —— 前面所有毫秒换算都会错。

本脚本实测：
  1. 主循环一圈消耗多少指令
  2. 状态机被调用多少次 / 每多少次指令
  3. 换算成 72 MHz 下的真实微秒

用法: python t_clock.py [固件]
"""
import struct
import sys

import lens_sim as L
from unicorn import *
from unicorn.arm_const import *

FW = sys.argv[1] if len(sys.argv) > 1 else 'fw_F051_ver03.bin'
CORE_CLK = 72_000_000
CYC_PER_MS = CORE_CLK // 1000          # 72000

sim = L.LensSim(FW, verbose=False, inject_iris=False)
uc = sim.uc
ST = 0x20007874
SAFE = 0x0802E41C

CNT = {}
INSN = {'n': 0}


def hk(a, nm):
    def cb(u, addr, size, user):
        CNT[nm] = CNT.get(nm, 0) + 1
    uc.hook_add(UC_HOOK_CODE, cb, begin=a, end=a)


for a, nm in [(0x0802E43A, 'loop_end'),      # 主循环圈尾
              (0x0802E40E, 'loop_head'),     # 主循环圈头
              (0x0804959A, 'sm'),            # 状态机
              (0x08049444, 'task'),          # 电机任务
              (0x08049A1A, 'decr'),          # 递减器
              (0x080376C6, 'motor_disp')]:
    hk(a, nm)


def rd(a):
    try:
        return struct.unpack('<I', uc.mem_read(a, 4))[0]
    except Exception:
        return -1


def step(n=500):
    pc = uc.reg_read(UC_ARM_REG_PC)
    try:
        uc.emu_start(pc | 1, 0, 0, n)
    except UcError as e:
        if e.errno not in (UC_ERR_READ_UNMAPPED, UC_ERR_WRITE_UNMAPPED,
                           UC_ERR_FETCH_UNMAPPED):
            return False
    INSN['n'] += n
    sim.cycles += n
    sim._refresh_devices()
    return True


uc.reg_write(UC_ARM_REG_MSP, struct.unpack('<I', sim.fw[0:4])[0])
uc.reg_write(UC_ARM_REG_PC, 0x08003450)
uc.reg_write(UC_ARM_REG_XPSR, 0)

# ---- boot ----
pc = 0x08003450
for _ in range(3000):
    if not step(500):
        break
    pc = uc.reg_read(UC_ARM_REG_PC)
    if pc == SAFE:
        break
if pc != SAFE:
    print('boot 失败 PC=0x%08X' % pc)
    sys.exit(1)

print('boot 完成, 已执行约 %d 条指令' % INSN['n'])
print('SystemCoreClock = %d Hz, 1 ms = %d 周期' % (CORE_CLK, CYC_PER_MS))
print()

# ---- 测主循环空转速度 ----
base_insn = INSN['n']
base_loops = CNT.get('loop_end', 0)
base_sm = CNT.get('sm', 0)

RUN = 300_000
while INSN['n'] < base_insn + RUN:
    if not step(500):
        break

d_insn = INSN['n'] - base_insn
d_loops = CNT.get('loop_end', 0) - base_loops
d_sm = CNT.get('sm', 0) - base_sm

print('=== 主循环空转（无事件）===')
print('  执行指令      : %d' % d_insn)
print('  主循环圈数    : %d' % d_loops)
print('  状态机调用    : %d' % d_sm)
if d_loops:
    per_loop = d_insn / d_loops
    print('  每圈指令数    : %.1f' % per_loop)
    # 1 指令 ≈ 1 周期（Cortex-M4 多数指令单周期，粗略）
    us_per_loop = per_loop / CORE_CLK * 1e6
    print('  每圈耗时      : ≈ %.2f us' % us_per_loop)
    print('  1 ms 内圈数   : ≈ %.1f' % (CYC_PER_MS / per_loop))
    print()
    print('  ★ 若状态机每圈被调一次, 则「一拍」≈ %.2f us' % us_per_loop)
    print('  ★ 50 拍 ≈ %.0f us = %.2f ms' % (us_per_loop * 50, us_per_loop * 50 / 1000))
else:
    print('  !! 主循环没有转圈（可能卡在某处）  PC=0x%08X'
          % uc.reg_read(UC_ARM_REG_PC))

print()
print('=== 有事件时（进 state 4, [+0x3C]=50）===')
uc.mem_write(ST + 0x50, bytes([1]))
uc.mem_write(ST + 0x14, struct.pack('<I', 0))
uc.mem_write(ST + 0x18, struct.pack('<I', 0))
uc.mem_write(ST + 0x10, struct.pack('<I', 10))

b_i = INSN['n']
b_l = CNT.get('loop_end', 0)
b_s = CNT.get('sm', 0)
b_t = CNT.get('task', 0)

while INSN['n'] < b_i + 400_000:
    if not step(500):
        break
    if uc.reg_read(UC_ARM_REG_PC) == 0x08049782:
        uc.mem_write(0x200082D0 + 7, bytes([0]))
    if CNT.get('pack', 0) > 0 and CNT.get('sm', 0) - b_s > 60:
        break

print('  执行指令      : %d' % (INSN['n'] - b_i))
print('  主循环圈数    : %d' % (CNT.get('loop_end', 0) - b_l))
print('  状态机调用    : %d' % (CNT.get('sm', 0) - b_s))
print('  电机任务调用  : %d' % (CNT.get('task', 0) - b_t))
print('  递减器调用    : %d' % CNT.get('decr', 0))
print('  当前 [+0x3C]  : %d' % struct.unpack('<i', uc.mem_read(ST + 0x3C, 4))[0])
print()
print('RESULT loop_insn=%.1f sm_calls=%d task_calls=%d decr_calls=%d'
      % (per_loop if d_loops else -1,
         CNT.get('sm', 0) - b_s, CNT.get('task', 0) - b_t, CNT.get('decr', 0)))
