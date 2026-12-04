#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""t_gpio.py — 摸设备层：GPIO 读写有多密集、协议大概多复杂

背景：
  仿真器把 GPIO IDR 全部设成 0xFFFF（"永远应答"），这让握手立即成功，
  但也意味着任何依赖真实应答时序的初始化动作都不会真正发生。
  热机窗口（0x08039E54）之后的初始化序列在仿真里跑不出光圈动作，
  根因就在这一层。

本脚本统计 boot 期间：
  1. GPIO 区读写总次数
  2. 按 PC 归类的热点（哪个函数在驱动协议）
  3. IDR/ODR/MODER 各占多少

用法: python t_gpio.py [固件]
"""
import struct
import sys

import lens_sim as L
from unicorn import *
from unicorn.arm_const import *

FW = sys.argv[1] if len(sys.argv) > 1 else 'fw_F051_ver03.bin'
LIMIT = 400_000

sim = L.LensSim(FW, verbose=False, inject_iris=False)
uc = sim.uc

ACC = {'r': 0, 'w': 0}
PER_PC_R = {}
PER_PC_W = {}
PER_REG = {}

GPIO_LO, GPIO_HI = 0x48000000, 0x48002000


def reg_name(a):
    off = (a - GPIO_LO) % 0x400
    return {0x00: 'MODER', 0x04: 'OTYPER', 0x08: 'OSPEEDR', 0x0C: 'PUPDR',
            0x10: 'IDR', 0x14: 'ODR', 0x18: 'BSRR', 0x1C: 'LCKR'}.get(off, '+0x%X' % off)


def on_read(u, access, addr, size, value, user):
    ACC['r'] += 1
    pc = u.reg_read(UC_ARM_REG_PC)
    PER_PC_R[pc] = PER_PC_R.get(pc, 0) + 1
    k = reg_name(addr)
    PER_REG[k] = PER_REG.get(k, 0) + 1


def on_write(u, access, addr, size, value, user):
    ACC['w'] += 1
    pc = u.reg_read(UC_ARM_REG_PC)
    PER_PC_W[pc] = PER_PC_W.get(pc, 0) + 1
    k = reg_name(addr)
    PER_REG[k] = PER_REG.get(k, 0) + 1


uc.hook_add(UC_HOOK_MEM_READ, on_read, begin=GPIO_LO, end=GPIO_HI - 1)
uc.hook_add(UC_HOOK_MEM_WRITE, on_write, begin=GPIO_LO, end=GPIO_HI - 1)

uc.reg_write(UC_ARM_REG_MSP, struct.unpack('<I', sim.fw[0:4])[0])
uc.reg_write(UC_ARM_REG_PC, 0x08003450)
uc.reg_write(UC_ARM_REG_XPSR, 0)

n = 0
pc = 0x08003450
while n < LIMIT:
    try:
        uc.emu_start(pc | 1, 0, 0, 2000)
    except UcError as e:
        if e.errno not in (UC_ERR_READ_UNMAPPED, UC_ERR_WRITE_UNMAPPED,
                           UC_ERR_FETCH_UNMAPPED):
            break
    n += 2000
    sim._refresh_devices()
    pc = uc.reg_read(UC_ARM_REG_PC)
    if pc == 0x0802E41C and n > 60000:
        break

print('固件: %s   执行 %d 条指令' % (FW, n))
print()
print('GPIO 访问总计: 读 %d 次, 写 %d 次  (比例 %.1f : 1)'
      % (ACC['r'], ACC['w'], ACC['r'] / max(ACC['w'], 1)))
print()
print('按寄存器:')
for k, v in sorted(PER_REG.items(), key=lambda x: -x[1]):
    print('   %-8s %d' % (k, v))
print()
print('读热点 PC (前 12):')
for p, c in sorted(PER_PC_R.items(), key=lambda x: -x[1])[:12]:
    print('   PC=%08X  x%d' % (p, c))
print()
print('写热点 PC (前 12):')
for p, c in sorted(PER_PC_W.items(), key=lambda x: -x[1])[:12]:
    print('   PC=%08X  x%d' % (p, c))
print()
print('RESULT gpio_read=%d gpio_write=%d' % (ACC['r'], ACC['w']))
