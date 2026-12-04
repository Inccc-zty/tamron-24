#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""t_ignite3.py — 带寄存器保护的点火（修正 t_ignite2 的驱动缺陷）

t_ignite2 的问题：
  在安全点 0x0802E41C 直接用 `LR=SAFE; PC=fn` 发起调用，返回后 r4 被污染。
  主循环的 r4 是槽索引（0..15），一旦被改成大数，下一次 `0x0802E422`
  就会算出 0x2004A058 这种越界地址 —— 看起来像固件崩了，其实是驱动的问题。

本脚本在调用前后保存/恢复 r4-r11、LR、APSR，只保留 r0 作为返回值。

点火序列（据 2026-10-18 追链）：
  1. iris_start 0x08034ED0  → SetEvent([0x20001DFC]=0x00020003)
     class2 slot3 的 state 由 16 变 1（已实测验证）
  2. class2 派发器 0x0802E380 → 调 obj->fn = 0x08034EFB（iris 事件处理）
  3. 0x08034EF8 → 18 个 bl → 最终到 0x08039E02 → 0x08039F0A（上层状态机）

用法: python t_ignite3.py [固件]
"""
import struct
import sys

import lens_sim as L
from unicorn import *
from unicorn.arm_const import *

FW = sys.argv[1] if len(sys.argv) > 1 else 'fw_F051_ver03.bin'
SAFE = 0x0802E41C
UPPER = 0x20007E70

WATCH = {
    0x08034ED0: 'iris_start',
    0x0802E380: 'disp2',
    0x08034EFA: 'iris_evt',
    0x08039E02: 'iris_cmd',
    0x08039F0A: 'upper_sm',
    0x08039E54: 'hot_gate',
    0x0803380C: 'iris_run',
    0x08034F78: 'pipeline',
    0x080376C6: 'motor_disp',
    0x08037EA0: 'move_exec',
    0x0804959A: 'cmd_sm',
    0x08049444: 'motor_task',
    0x08049A1A: 'decr',
    0x0804970A: 'executor',
    0x08037E48: 'pack_fn',
}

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


# ★ 精确安全点：用 CODE hook + emu_stop，而不是轮询 PC。
#   轮询会因分块跨越而错过 0x0802E41C（主循环一圈就有一次，300 条指令可能连过两次）。
HIT = {'at': False}


def _safe_hook(u, addr, size, user):
    HIT['at'] = True
    u.emu_stop()


uc.hook_add(UC_HOOK_CODE, _safe_hook, begin=SAFE, end=SAFE)


def to_safe(lim=5000):
    for _ in range(lim):
        if uc.reg_read(UC_ARM_REG_PC) == SAFE:
            return True
        HIT['at'] = False
        if not step(400):
            break
        if HIT['at']:
            return True
    return uc.reg_read(UC_ARM_REG_PC) == SAFE


CALLER_REGS = [UC_ARM_REG_R4, UC_ARM_REG_R5, UC_ARM_REG_R6, UC_ARM_REG_R7,
               UC_ARM_REG_R8, UC_ARM_REG_R9, UC_ARM_REG_R10, UC_ARM_REG_R11,
               UC_ARM_REG_R12, UC_ARM_REG_LR, UC_ARM_REG_XPSR]


def call_safe(fn, r0=0, r1=0, limit=1200):
    """带寄存器保护的手工调用；只保留 r0 返回值"""
    saved = {r: uc.reg_read(r) for r in CALLER_REGS}
    uc.reg_write(UC_ARM_REG_R0, r0)
    uc.reg_write(UC_ARM_REG_R1, r1)
    uc.reg_write(UC_ARM_REG_LR, SAFE | 1)
    uc.reg_write(UC_ARM_REG_PC, fn | 1)
    ok = False
    for _ in range(limit):
        HIT['at'] = False
        if not step(300):
            break
        if HIT['at'] or uc.reg_read(UC_ARM_REG_PC) == SAFE:
            ok = True
            break
    ret = uc.reg_read(UC_ARM_REG_R0)
    if ok:
        # ★ 关键：恢复主循环的寄存器现场
        for r, v in saved.items():
            uc.reg_write(r, v)
    return ok, ret


uc.reg_write(UC_ARM_REG_MSP, struct.unpack('<I', sim.fw[0:4])[0])
uc.reg_write(UC_ARM_REG_PC, 0x08003450)
uc.reg_write(UC_ARM_REG_XPSR, 0)
if not to_safe():
    print('boot 失败 PC=0x%08X' % uc.reg_read(UC_ARM_REG_PC))
    sys.exit(1)

print('boot 完成   PC=0x%08X' % uc.reg_read(UC_ARM_REG_PC))
print('  iris 对象 ID [0x20001DFC] = 0x%08X (class=%d slot=%d)'
      % (rd(0x20001DFC), rd(0x20001DFC) >> 16, rd(0x20001DFC) & 0xFFFF))
print('  class2 slot3 state = %d  (16=未激活, 1=待派发)'
      % rd(0x20007710))
print('  obj->fn [0x20001E00] = 0x%08X' % rd(0x20001E00))
print()

# 设备就绪 + 假对象
uc.mem_write(0x20001DE0, struct.pack('<I', 1))
FAKE = 0x20001E80
obj = bytearray(0x20)
struct.pack_into('<H', obj, 0x04, 0x1000)
struct.pack_into('<H', obj, 0x06, 0x1000)
struct.pack_into('<H', obj, 0x0E, 7)
uc.mem_write(FAKE, bytes(obj))
ok, ret = call_safe(0x0803BED6, FAKE)
print('设备绑定: ok=%s 返回=0x%08X' % (ok, ret))

# ★ 点火
ok, ret = call_safe(0x08034ED0)
print('iris_start: ok=%s 返回=0x%08X' % (ok, ret))
print('  → class2 slot3 state = %d (1=已激活)' % rd(0x20007710))
print()

print('派发 class2（3 轮）:')
for i in range(3):
    ok, ret = call_safe(0x0802E380)
    print('  第%d轮 ok=%s  iris_evt=%d upper_sm=%d'
          % (i + 1, ok, CNT.get('iris_evt', 0), CNT.get('upper_sm', 0)))
print()

# 自由运行
print('自由运行 40 万条指令...')
n = 0
last = rd(UPPER + 4, 1)
seq = []
while n < 400000:
    HIT['at'] = False
    if not step(2000):
        break
    n += 2000
    if uc.reg_read(UC_ARM_REG_PC) == 0x08049782:
        uc.mem_write(0x200082D0 + 7, bytes([0]))
    cur = rd(UPPER + 4, 1)
    if cur != last:
        seq.append((n, cur))
        last = cur

print('  上层状态迁移 %d 次: %s'
      % (len(seq), ' '.join('+%d→0x%02X' % (c, s) for c, s in seq[:20]) or '无'))
print()
print('统计:')
for nm in WATCH.values():
    n2 = CNT.get(nm, 0)
    if n2:
        print('  %-12s %-5d  首次 LR=%08X' % (nm, n2, FIRST.get(nm, 0)))
print()
print('RESULT iris_evt=%d iris_cmd=%d upper_sm=%d hot_gate=%d state=0x%02X trans=%d'
      % (CNT.get('iris_evt', 0), CNT.get('iris_cmd', 0), CNT.get('upper_sm', 0),
         CNT.get('hot_gate', 0), rd(UPPER + 4, 1), len(seq)))
