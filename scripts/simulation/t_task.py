#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""t_task.py — 驱动**电机任务** 0x08049444（而不是状态机 0x0804959A）

这是 A1 报告留下的空洞：状态机 0x0804959A 的 state 9 不看 [+0x44]，
真正按 [+0x44] 节流发包的是电机任务 0x08049444。闸门 B 只有在这里才可见。

电机任务每拍做四件事（dump_49444.asm）：
  1. bl 0x08049A1A        递减 [+0x3C] [+0x40] [+0x44] [+0x48]
  2. [+0x38] 忙 -> 复位状态并返回
  3. [+0x60]==0 -> [+0x40] = -1 (无限期) 并调 0x0802E5B0
  4. [+0x40]==0 -> 收尾；否则若 state==9 且 [+0x44]==0 -> **发包**

用法:
  python t_task.py <固件> [拍数] [throttle]
"""
import struct
import sys

import lens_sim as L
from unicorn import *
from unicorn.arm_const import *

FW = sys.argv[1] if len(sys.argv) > 1 else 'fw_F051_ver03.bin'
MAXK = int(sys.argv[2]) if len(sys.argv) > 2 else 300
THROTTLE = int(sys.argv[3]) if len(sys.argv) > 3 else 10

sim = L.LensSim(FW, verbose=False, inject_iris=False)
uc = sim.uc
ST = 0x20007874
SAFE = 0x0802E41C          # 铁律: 绝不能用 0x0802E41A (那是 str r0,[r5])
CNT = {}


def hk(a, nm):
    def cb(u, addr, size, user):
        CNT[nm] = CNT.get(nm, 0) + 1
    uc.hook_add(UC_HOOK_CODE, cb, begin=a, end=a)


for a, nm in [(0x08049444, 'task'), (0x0804959A, 'sm'), (0x0804970A, 'exec'),
              (0x08037E48, 'pack'), (0x08049A1A, 'decr')]:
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
    sim.cycles += n
    sim._refresh_devices()
    return True


def to_safe(lim=3000):
    for _ in range(lim):
        if uc.reg_read(UC_ARM_REG_PC) == SAFE:
            return True
        if not step(500):
            break
    return uc.reg_read(UC_ARM_REG_PC) == SAFE


def call_fn(t, ret):
    uc.reg_write(UC_ARM_REG_LR, ret | 1)
    uc.reg_write(UC_ARM_REG_PC, t | 1)


def tick():
    sim.vtick += 1
    try:
        uc.mem_write(L.TICK_VAR, struct.pack('<I', sim.vtick))
        uc.mem_write(0x200084FC, struct.pack('<I', sim.vtick))
    except Exception:
        pass


def push_executor_out():
    """执行器尾部自旋, 手工推到出口 (条件在真机上都成立)"""
    for _ in range(8):
        p = uc.reg_read(UC_ARM_REG_PC)
        if p in (0x08049782, 0x08049784, 0x08049786, 0x08049788):
            uc.mem_write(0x200082D0 + 7, bytes([0]))
            uc.reg_write(UC_ARM_REG_PC, 0x0804978A | 1)
            step(300)
        elif p in (0x0804978A, 0x0804978C, 0x0804978E):
            uc.reg_write(UC_ARM_REG_PC, 0x08049792 | 1)
            step(300)
        elif 0x0804979E <= p <= 0x080497C0:
            uc.mem_write(0x20008360, struct.pack('<I', (sim.vtick - 4) & 0xFFFFFFFF))
            step(300)
        else:
            return


# ---- 1. boot 到主循环 ----
uc.reg_write(UC_ARM_REG_MSP, struct.unpack('<I', sim.fw[0:4])[0])
uc.reg_write(UC_ARM_REG_PC, 0x08003450)
uc.reg_write(UC_ARM_REG_XPSR, 0)
if not to_safe():
    print('boot 失败 PC=0x%08X' % uc.reg_read(UC_ARM_REG_PC))
    sys.exit(1)

# ---- 2. 绑定假设备 ----
FAKE = 0x20001E80
obj = bytearray(0x20)
struct.pack_into('<H', obj, 0x04, 0x1000)
struct.pack_into('<H', obj, 0x06, 0x1000)
struct.pack_into('<H', obj, 0x0E, 7)
uc.mem_write(FAKE, bytes(obj))
uc.mem_write(0x20001DE0, struct.pack('<I', 1))
uc.reg_write(UC_ARM_REG_R0, FAKE)
call_fn(0x0803BED6, SAFE)
if not to_safe():
    print('绑定后未回安全点 PC=0x%08X' % uc.reg_read(UC_ARM_REG_PC))
    sys.exit(1)

# ---- 3. 起点: 直接进 state 9, 相当于"已经装好参数, 等着发包" ----
uc.mem_write(ST + 0x50, bytes([9]))
uc.mem_write(ST + 0x14, struct.pack('<I', 0))       # 位置无效 => 目标 0xFFFF
uc.mem_write(ST + 0x18, struct.pack('<I', 0))       # bit31=0 => 走执行器分支
uc.mem_write(ST + 0x10, struct.pack('<I', THROTTLE))
uc.mem_write(ST + 0x44, struct.pack('<I', 0))       # 节流初值 0 => 本拍可发
uc.mem_write(ST + 0x40, struct.pack('<I', 0xFFFFFFFF))
uc.mem_write(ST + 0x60, struct.pack('<I', 1))       # 不让它把 +0x40 设成 -1
uc.mem_write(ST + 0x38, bytes([0]))                 # 不忙
uc.mem_write(ST + 0x08, struct.pack('<I', 0))
uc.mem_write(ST + 0x0C, struct.pack('<I', 0))

rows = []
dev_ok = False
for k in range(MAXK):
    if uc.reg_read(UC_ARM_REG_PC) != SAFE:
        rows.append((k, 'LOST', uc.reg_read(UC_ARM_REG_PC), 0, 0, 0, 0))
        break
    # ★ 每拍只调电机任务, 不再调状态机 —— 这才是 [+0x44] 生效的那一层
    call_fn(0x08049444, SAFE)
    ok = False
    for _ in range(200):
        if not step(400):
            break
        push_executor_out()
        if uc.reg_read(UC_ARM_REG_PC) == SAFE:
            ok = True
            break
    st = uc.mem_read(ST + 0x50, 1)[0]
    c3c = struct.unpack('<i', uc.mem_read(ST + 0x3C, 4))[0]
    c44 = rd(ST + 0x44)
    c40 = struct.unpack('<i', uc.mem_read(ST + 0x40, 4))[0]
    rows.append((k, 'ok' if ok else 'LOST', st, c3c, c44, c40))
    if k == 0:
        dev_ok = rd(0x200084D0) == FAKE
    tick()
    if not ok:
        break

print()
print('固件: %s   初始 throttle=%d' % (FW, THROTTLE))
print(' k  state  cd3C  cd44    cd40    pack')
for r in rows[:40]:
    if r[1] == 'LOST':
        print(' %3d  LOST @0x%08X' % (r[0], r[2]))
        continue
    print(' %3d   %2d    %4d  %4d  %10d    %d'
          % (r[0], r[2], r[3], r[4], r[5], CNT.get('pack', 0)))
print()
print('设备指针保留=%s  [0x200084D0]=%08X' % (dev_ok, rd(0x200084D0)))
print('调用计数: ' + '  '.join('%s=%d' % (k, v) for k, v in sorted(CNT.items())))
print('RESULT total=%d pack=%d throttle=%d'
      % (len(rows), CNT.get('pack', 0), THROTTLE))
