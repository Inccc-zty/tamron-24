#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""t_ignite2.py — 第二把钥匙：iris_start (SetEvent)

追链结果（2026-10-18）：
  0x08039F0A (上层状态机) ← bl 0x08039EB6
  ← 属函数 0x08039E02 (iris 命令处理器) ← bl 0x0803388E
  ← 属函数 0x0803380C (run 态) ← 只出现在 flash 0x0804E97C (三态表 run 项)
  三态表 0x0804E970 = {init=0x080336E1, ?, ?, run=0x0803380D}
  但该表既无指令引用、RAM 里也没有指针 → 说明它是被 SetEvent 机制激活的。

所以真正入口应是 iris_start 0x08034ED0（SetEvent 包装）。
本脚本对比三种点火方式，看哪种能让上层状态机真的动起来。

用法: python t_ignite2.py [固件]
"""
import struct
import sys

import lens_sim as L
from unicorn import *
from unicorn.arm_const import *

FW = sys.argv[1] if len(sys.argv) > 1 else 'fw_F051_ver03.bin'
SAFE = 0x0802E41C
UPPER = 0x20007E70
ST = 0x20007874

WATCH = {
    0x08034ED0: 'iris_start',
    0x08034D70: 'iris_init',
    0x0803380C: 'iris_run',
    0x08039E02: 'iris_cmd',
    0x08039F0A: 'upper_sm',
    0x08034F78: 'pipeline',
    0x080376C6: 'motor_disp',
    0x08037EA0: 'move_exec',
    0x0804959A: 'cmd_sm',
    0x08049444: 'motor_task',
    0x08049A1A: 'decr',
    0x0804970A: 'executor',
    0x08037E48: 'pack_fn',
}


def run_once(label, steps):
    sim = L.LensSim(FW, verbose=False, inject_iris=False)
    uc = sim.uc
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

    def rd(a, n=4):
        try:
            return int.from_bytes(uc.mem_read(a, n), 'little')
        except Exception:
            return -1

    def step(n=400):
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

    def to_safe(lim=4000):
        for _ in range(lim):
            if uc.reg_read(UC_ARM_REG_PC) == SAFE:
                return True
            if not step(500):
                break
        return False

    def call(addr, r0=0):
        uc.reg_write(UC_ARM_REG_R0, r0)
        uc.reg_write(UC_ARM_REG_LR, SAFE | 1)
        uc.reg_write(UC_ARM_REG_PC, addr | 1)
        for _ in range(800):
            if not step(300):
                return False
            if uc.reg_read(UC_ARM_REG_PC) == SAFE:
                return True
        return False

    uc.reg_write(UC_ARM_REG_MSP, struct.unpack('<I', sim.fw[0:4])[0])
    uc.reg_write(UC_ARM_REG_PC, 0x08003450)
    uc.reg_write(UC_ARM_REG_XPSR, 0)
    if not to_safe():
        print('%-22s boot 失败' % label)
        return

    # 设备就绪 + 假对象
    uc.mem_write(0x20001DE0, struct.pack('<I', 1))
    FAKE = 0x20001E80
    obj = bytearray(0x20)
    struct.pack_into('<H', obj, 0x04, 0x1000)
    struct.pack_into('<H', obj, 0x06, 0x1000)
    struct.pack_into('<H', obj, 0x0E, 7)
    uc.mem_write(FAKE, bytes(obj))
    call(0x0803BED6, FAKE)          # 设备绑定

    for fn, arg in steps:
        call(fn, arg)

    # 自由跑一段，看状态机是否自持
    n = 0
    states = []
    last = rd(UPPER + 4, 1)
    while n < 400000:
        if not step(2000):
            break
        n += 2000
        if uc.reg_read(UC_ARM_REG_PC) == 0x08049782:
            uc.mem_write(0x200082D0 + 7, bytes([0]))
        cur = rd(UPPER + 4, 1)
        if cur != last:
            states.append(cur)
            last = cur

    keys = ['iris_start', 'iris_run', 'iris_cmd', 'upper_sm', 'hot_gate',
            'pipeline', 'motor_disp', 'move_exec', 'cmd_sm', 'motor_task',
            'decr', 'executor', 'pack_fn']
    print('%-22s 状态=0x%02X 迁移%d次  %s'
          % (label, rd(UPPER + 4, 1), len(states),
             ' '.join('%s=%d' % (k, CNT.get(k, 0))
                      for k in keys if CNT.get(k, 0))))
    for k in ('upper_sm', 'iris_cmd', 'iris_run'):
        if k in FIRST:
            print('%-22s   %s 首次由 LR=0x%08X 调用' % ('', k, FIRST[k]))


print('对比三种点火方式（各自独立跑一遍）:')
print()
run_once('A. 只 iris_start', [(0x08034ED0, 0)])
run_once('B. start + cmd(1) + cmd(2)',
         [(0x08034ED0, 0), (0x080340E0, 1), (0x080340FE, 2)])
run_once('C. 只 cmd(1)+cmd(2)',
         [(0x080340E0, 1), (0x080340FE, 2)])
print()
print('说明：状态=0x00 且 upper_sm=0 表示这条链没被点亮')
