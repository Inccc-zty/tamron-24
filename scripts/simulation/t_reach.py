#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""t_reach.py — 可达性验证：电机任务 0x08049444 到底会不会被调用

背景：
  静态扫描（capstone 全量 178103 条 + 逐字节指针扫描）显示 0x08049444
  在固件里**零引用**。递减器 0x08049A1A 的唯一调用者是 0x0804944E，
  所以如果电机任务不可达，[+0x3C] 永远不减，状态机会永久卡在 state 4。

  这直接动摇「104 拍」这个结论 —— 因为 t_smdrive.py 里的递减是我手工做的。

本脚本：boot 后全速跑 + 周期性注入 SysTick/IRQ46，统计这些函数是否被调用。

用法: python t_reach.py [固件] [指令数]
"""
import struct
import sys

import lens_sim as L
from unicorn import *
from unicorn.arm_const import *

FW = sys.argv[1] if len(sys.argv) > 1 else 'fw_F051_ver03.bin'
LIMIT = int(sys.argv[2]) if len(sys.argv) > 2 else 20_000_000

sim = L.LensSim(FW, verbose=False, inject_iris=False)
uc = sim.uc
SAFE = 0x0802E41C

WATCH = {
    0x08049444: '电机任务',
    0x08049A1A: '递减器',
    0x0804959A: '状态机',
    0x0804970A: '执行器',
    0x08037E48: 'pack_fn',
    0x08034F78: '光圈流水线',
    0x080376C6: 'motor分派',
    0x08037EA0: '移动执行',
    0x08034ED0: 'iris_start',
    0x08034D70: 'iris_init',
}
CNT = {}
FIRST = {}


def hk(a, nm):
    def cb(u, addr, size, user):
        CNT[nm] = CNT.get(nm, 0) + 1
        if nm not in FIRST:
            FIRST[nm] = u.reg_read(UC_ARM_REG_LR)
    uc.hook_add(UC_HOOK_CODE, cb, begin=a, end=a)


for a, nm in WATCH.items():
    hk(a, nm)


def rd(a):
    try:
        return struct.unpack('<I', uc.mem_read(a, 4))[0]
    except Exception:
        return -1


uc.reg_write(UC_ARM_REG_MSP, struct.unpack('<I', sim.fw[0:4])[0])
uc.reg_write(UC_ARM_REG_PC, 0x08003450)
uc.reg_write(UC_ARM_REG_XPSR, 0)

acc = {'n': 0}
pc = 0x08003450
# boot
while acc['n'] < LIMIT:
    try:
        uc.emu_start(pc | 1, 0, 0, 2000)
    except UcError as e:
        if e.errno not in (UC_ERR_READ_UNMAPPED, UC_ERR_WRITE_UNMAPPED,
                           UC_ERR_FETCH_UNMAPPED):
            break
    acc['n'] += 2000
    sim._refresh_devices()
    pc = uc.reg_read(UC_ARM_REG_PC)
    if pc == SAFE:
        break

boot_insn = acc['n']
print('boot 完成: %d 条指令, PC=0x%08X' % (boot_insn, pc))
print('现在全速跑 %d 条指令, 观察各函数是否被调用...' % (LIMIT - boot_insn))
print()

# 全速跑（不手工驱动任何函数）
while acc['n'] < LIMIT:
    try:
        uc.emu_start(pc | 1, 0, 0, 5000)
    except UcError as e:
        if e.errno not in (UC_ERR_READ_UNMAPPED, UC_ERR_WRITE_UNMAPPED,
                           UC_ERR_FETCH_UNMAPPED):
            print('停止: %s' % e)
            break
    acc['n'] += 5000
    sim._refresh_devices()
    pc = uc.reg_read(UC_ARM_REG_PC)
    # 如果卡在死循环里，PC 会重复，这里不做处理，靠指令上限

print('执行总量: %d 条指令 (≈ %.1f ms @72MHz)'
      % (acc['n'], acc['n'] / 72000.0))
print()
print('%-14s %10s  %s' % ('函数', '调用次数', '首次调用者的 LR'))
for a, nm in WATCH.items():
    n = CNT.get(nm, 0)
    lr = FIRST.get(nm)
    print('%-14s %10d  %s' % (nm, n, ('0x%08X' % lr) if lr else '—'))
print()
print('最终 PC = 0x%08X' % uc.reg_read(UC_ARM_REG_PC))
print('RESULT ' + ' '.join('%s=%d' % (nm, CNT.get(nm, 0)) for nm in WATCH.values()))
