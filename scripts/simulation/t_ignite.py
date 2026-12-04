#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""t_ignite.py — 假钥匙点火：绕过机身命令协议，直接敲命令处理入口

发现（2026-10-18）：
  IRQ46 (0x08032050) 其实是**通信外设中断**（基址 0x40013400）。
  它检测状态位后调 0x080340E0 / 0x080340FE，而这两个函数只做一件事：

    080340E0:
      r0 = [0x2000848C]        ; 回调指针
      if r0 == 0: return
      if [0x20001E7B] == 0: return
      r0 = 1
      blx [0x2000848C]         ; ★ 调用，参数 1

    080340FE: 同上，参数 2

  boot 后实测：
    [0x2000848C] = 0x0803D5F9   （回调已注册）
    [0x20001E7B] = 0x01         （门控已打开）

  ⇒ **不需要知道帧格式，直接调这两个入口就能点火。**

用法: python t_ignite.py [固件] [1|2|12]
"""
import struct
import sys

import lens_sim as L
from unicorn import *
from unicorn.arm_const import *

FW = sys.argv[1] if len(sys.argv) > 1 else 'fw_F051_ver03.bin'
WHICH = sys.argv[2] if len(sys.argv) > 2 else '12'

SAFE = 0x0802E41C
UPPER = 0x20007E70

sim = L.LensSim(FW, verbose=False, inject_iris=False)
uc = sim.uc
CNT = {}


def hk(a, nm):
    def cb(u, addr, size, user):
        CNT[nm] = CNT.get(nm, 0) + 1
    uc.hook_add(UC_HOOK_CODE, cb, begin=a, end=a)


for a, nm in [(0x08039F0A, 'upper_sm'), (0x08039E54, 'hot_gate'),
              (0x08034F78, 'pipeline'), (0x080376C6, 'motor_disp'),
              (0x08037EA0, 'move_exec'), (0x0804959A, 'cmd_sm'),
              (0x08049444, 'motor_task'), (0x08049A1A, 'decr'),
              (0x0803D5F8, 'cmd_cb'), (0x080340E0, 'entry1'),
              (0x080340FE, 'entry2')]:
    hk(a, nm)


def rd(a, n=4):
    try:
        return int.from_bytes(uc.mem_read(a, n), 'little')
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


def call(addr, arg):
    """在安全点发起一次调用"""
    uc.reg_write(UC_ARM_REG_R0, arg)
    uc.reg_write(UC_ARM_REG_LR, SAFE | 1)
    uc.reg_write(UC_ARM_REG_PC, addr | 1)
    for _ in range(600):
        if not step(300):
            return False
        if uc.reg_read(UC_ARM_REG_PC) == SAFE:
            return True
    return False


# ---- boot ----
uc.reg_write(UC_ARM_REG_MSP, struct.unpack('<I', sim.fw[0:4])[0])
uc.reg_write(UC_ARM_REG_PC, 0x08003450)
uc.reg_write(UC_ARM_REG_XPSR, 0)
if not to_safe():
    print('boot 失败 PC=0x%08X' % uc.reg_read(UC_ARM_REG_PC))
    sys.exit(1)

print('boot 完成')
print('  [0x2000848C] 回调 = 0x%08X' % rd(0x2000848C))
print('  [0x20001E7B] 门控 = 0x%02X' % rd(0x20001E7B, 1))
print('  [0x20007E70+4] 上层状态 = 0x%02X' % rd(UPPER + 4, 1))
print()

# 设备状态先置 1（"已探测"），这是 cmd_cb 里绑定的前置条件
uc.mem_write(0x20001DE0, struct.pack('<I', 1))
FAKE = 0x20001E80
obj = bytearray(0x20)
struct.pack_into('<H', obj, 0x04, 0x1000)
struct.pack_into('<H', obj, 0x06, 0x1000)
struct.pack_into('<H', obj, 0x0E, 7)
uc.mem_write(FAKE, bytes(obj))

for ch in WHICH:
    entry = 0x080340E0 if ch == '1' else 0x080340FE
    arg = 1 if ch == '1' else 2
    print('--- 点火: 调 0x%08X(参数 %d) ---' % (entry, arg))
    ok = call(entry, arg)
    print('    返回安全点: %s   PC=0x%08X'
          % (ok, uc.reg_read(UC_ARM_REG_PC)))
    print('    回调 cmd_cb 调用次数 = %d' % CNT.get('cmd_cb', 0))
    print('    上层状态机调用次数   = %d' % CNT.get('upper_sm', 0))
    print('    上层状态             = 0x%02X' % rd(UPPER + 4, 1))
    print()

# 点完火之后，让主循环自己跑一段，看上层状态机是否开始推进
print('--- 点火后自由运行 30 万条指令 ---')
base = sim.cycles
states = []
last = rd(UPPER + 4, 1)
n = 0
while n < 300000:
    if not step(2000):
        break
    n += 2000
    cur = rd(UPPER + 4, 1)
    if cur != last:
        states.append((sim.cycles - base, cur))
        last = cur

print('  上层状态迁移 %d 次' % len(states))
for c, s in states[:20]:
    print('    +%-8d → 0x%02X' % (c, s))
print()
print('最终统计:')
for nm in ('entry1', 'entry2', 'cmd_cb', 'upper_sm', 'hot_gate',
           'pipeline', 'motor_disp', 'move_exec', 'cmd_sm', 'motor_task',
           'decr'):
    print('   %-12s %d' % (nm, CNT.get(nm, 0)))
print()
print('RESULT cmd_cb=%d upper_sm=%d hot_gate=%d pipeline=%d state=0x%02X trans=%d'
      % (CNT.get('cmd_cb', 0), CNT.get('upper_sm', 0), CNT.get('hot_gate', 0),
         CNT.get('pipeline', 0), rd(UPPER + 4, 1), len(states)))
