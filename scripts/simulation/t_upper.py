#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""t_upper.py — 上层光圈状态机 0x08039F0A 的实时观测

结构（2026-10-18 确认）：
  0x20007E70      = 上层状态机控制块
    +0x04 (byte)  = **当前状态**（0,1,2,4..0x1D, 0xFF）
    +0x08         = 时间戳（与 now 相减判 2001 超时）
  0x08039F0A      = 分派器，返回 r7（0=有动作/-1=空闲）
  0x08039E54      = movw r1,#0x7D1 (2001)；超时后强置状态 0xFF
  0xFF → 0x0803A2FC，返回 -1，什么都不做（空闲态）
  0x1D → 0x0803A2EC，清 [0x20006DD4+0x4D]，返回 0

本脚本观察：boot 后这个状态机是否在自动推进，还是会停住等外部命令。

用法: python t_upper.py [固件] [指令数]
"""
import struct
import sys

import lens_sim as L
from unicorn import *
from unicorn.arm_const import *

FW = sys.argv[1] if len(sys.argv) > 1 else 'fw_F051_ver03.bin'
LIMIT = int(sys.argv[2]) if len(sys.argv) > 2 else 8_000_000

CTRL = 0x20007E70
sim = L.LensSim(FW, verbose=False, inject_iris=False)
uc = sim.uc

CALLS = {'dispatcher': 0, 'hot_gate': 0}
TRANS = []
LAST = {'st': None}


def rd(a, n=4):
    try:
        return int.from_bytes(uc.mem_read(a, n), 'little')
    except Exception:
        return -1


def on_disp(u, addr, size, user):
    CALLS['dispatcher'] += 1


def on_gate(u, addr, size, user):
    CALLS['hot_gate'] += 1


def on_ctrl_write(u, access, addr, size, value, user):
    if addr == CTRL + 4:
        st = value & 0xFF
        if st != LAST['st']:
            LAST['st'] = st
            TRANS.append((sim.cycles, st, u.reg_read(UC_ARM_REG_PC)))


uc.hook_add(UC_HOOK_CODE, on_disp, begin=0x08039F0A, end=0x08039F0A)
uc.hook_add(UC_HOOK_CODE, on_gate, begin=0x08039E54, end=0x08039E56)
uc.hook_add(UC_HOOK_MEM_WRITE, on_ctrl_write,
            begin=CTRL + 4, end=CTRL + 7)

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

print('固件: %s   执行 %d 条指令 (≈ %.1f ms @72MHz)'
      % (FW, n, n / 72000.0))
print()
print('分派器 0x08039F0A 调用 : %d 次' % CALLS['dispatcher'])
print('热机判断 0x08039E54 命中: %d 次' % CALLS['hot_gate'])
print('控制块 0x20007E70+4 终值: 0x%02X' % (rd(CTRL + 4, 1) & 0xFF))
print('时间戳 0x20007E70+8     : %d' % rd(CTRL + 8))
print()
if TRANS:
    print('状态迁移 %d 次（前 30）:' % len(TRANS))
    print('   %-10s %-6s %s' % ('cycles', 'state', '写入者 PC'))
    for c, st, wpc in TRANS[:30]:
        print('   %-10d 0x%02X   0x%08X' % (c, st, wpc))
else:
    print('状态从未改变 → 状态机 boot 后静止')
print()
print('RESULT dispatcher=%d hot_gate=%d state=0x%02X trans=%d'
      % (CALLS['dispatcher'], CALLS['hot_gate'], rd(CTRL + 4, 1) & 0xFF,
         len(TRANS)))
