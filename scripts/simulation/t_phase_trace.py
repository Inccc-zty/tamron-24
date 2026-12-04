#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""t_phase_trace.py — 运行时捕获「类派发」调用图，定位 PHASE=6 的触发者

【要解决的问题】
  PHASE(0x20008577) 的固件写者只有 4 个，其中写 6 的唯一位置是
  类1[+0x08] = 0x08033777（函数 0x08033776 的后半段）。
  问题：谁调用它？什么条件下调用？

【本脚本做法】
  1. hook 三个通用派发器，记录 (cls, arg1, arg2, 返回地址)：
       0x0802DD90 → vtable[cls][+0x00]
       0x0802DE0A → vtable[cls][+0x04]
       0x0802DE4C → vtable[cls][+0x08]
  2. hook 0x08033777（PHASE=6 写入者），记录 LR 与参数
  3. boot → 跑 N tick → 看是否触发
  4. 注入 F020 协议帧 → 再跑 → 看是否触发
  5. 手动触发各类消息处理器 → 再跑

证据性质：runtime。
"""
import struct
import sys

import lens_sim as L
from unicorn import *
from unicorn.arm_const import *

FW = 'fw_F051_ver03.bin'
MAXT = int(sys.argv[1]) if len(sys.argv) > 1 else 300

SAFE = 0x0802E41C
PHASE = 0x20008577
STATE = 0x20008580
DEV_STATE = 0x20001DE0
APERTURE_TGT = 0x20001DD2

DISP0, DISP2 = 0x0802E192, 0x0802E380
SYSTICK = 0x0802E154

# 三个通用派发器
DISPATCH = {
    0x0802DD90: '+0x00',
    0x0802DE0A: '+0x04',
    0x0802DE4C: '+0x08',
}
PHASE6_FN = 0x08033777

sim = L.LensSim(FW, verbose=False, inject_iris=False)
uc = sim.uc
REGSAVE = [UC_ARM_REG_R4, UC_ARM_REG_R5, UC_ARM_REG_R6, UC_ARM_REG_R7,
           UC_ARM_REG_R8, UC_ARM_REG_R9, UC_ARM_REG_R10, UC_ARM_REG_R11,
           UC_ARM_REG_R12, UC_ARM_REG_LR, UC_ARM_REG_XPSR]
STOP = [False]
LOG = []
PHASE6_CALLS = []


def rd(a, n=4):
    try:
        return int.from_bytes(uc.mem_read(a, n), 'little')
    except UcError:
        return -1


def wr(a, v, n=4):
    uc.mem_write(a, (v & ((1 << (n * 8)) - 1)).to_bytes(n, 'little'))


def on_code(u, addr, size, user):
    if addr in DISPATCH:
        cls = u.reg_read(UC_ARM_REG_R0)
        a1 = u.reg_read(UC_ARM_REG_R1)
        a2 = u.reg_read(UC_ARM_REG_R2)
        lr = u.reg_read(UC_ARM_REG_LR)
        LOG.append((DISPATCH[addr], cls, a1, a2, lr & ~1))
    elif addr == PHASE6_FN:
        PHASE6_CALLS.append((u.reg_read(UC_ARM_REG_LR) & ~1,
                             u.reg_read(UC_ARM_REG_R0),
                             u.reg_read(UC_ARM_REG_R1)))
    if addr == SAFE:
        STOP[0] = True
        u.emu_stop()


def step(n=1500):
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


def call(addr, args=(), limit=2500):
    keep = {r: uc.reg_read(r) for r in REGSAVE}
    sp = uc.reg_read(UC_ARM_REG_SP)
    for i, v in enumerate(args):
        uc.reg_write(UC_ARM_REG_R0 + i, v)
    ret, ok = -1, False
    uc.reg_write(UC_ARM_REG_LR, SAFE | 1)
    uc.reg_write(UC_ARM_REG_PC, addr | 1)
    for _ in range(limit):
        STOP[0] = False
        if not step(1000):
            break
        if STOP[0]:
            ret = uc.reg_read(UC_ARM_REG_R0)
            ok = True
            break
    uc.reg_write(UC_ARM_REG_SP, sp)
    for r, v in keep.items():
        uc.reg_write(r, v)
    return ok, ret


def run_ticks(n, label):
    print('\n--- %s: 跑 %d tick (SYSTICK + DISP0 + DISP2) ---' % (label, n))
    for t in range(n):
        call(SYSTICK, (), limit=300)
        call(DISP0, (), limit=300)
        call(DISP2, (), limit=300)
    print('  PHASE=%d STATE=%d  派发记录=%d  PHASE6调用=%d'
          % (rd(PHASE, 1), rd(STATE, 1), len(LOG), len(PHASE6_CALLS)))


def dump_log(tag):
    if not LOG:
        print('  [%s] 无派发记录' % tag)
        return
    print('  [%s] 派发记录 %d 条:' % (tag, len(LOG)))
    seen = {}
    for (slot, cls, a1, a2, lr) in LOG:
        k = (slot, cls, a1, a2, lr)
        seen[k] = seen.get(k, 0) + 1
    for (slot, cls, a1, a2, lr), n in sorted(seen.items(),
                                             key=lambda x: (x[0][0], x[0][1])):
        print('    %s cls=%d a1=%d a2=%d  ← 返回地址 0x%08X  (×%d)'
              % (slot, cls, a1, a2, lr, n))


def main():
    for a in list(DISPATCH.keys()) + [PHASE6_FN, SAFE]:
        uc.hook_add(UC_HOOK_CODE, on_code, begin=a, end=a)

    uc.reg_write(UC_ARM_REG_MSP, struct.unpack('<I', sim.fw[0:4])[0])
    uc.reg_write(UC_ARM_REG_PC, 0x08003450)
    uc.reg_write(UC_ARM_REG_XPSR, 0)
    assert to_safe(), 'boot 失败'
    print('boot 成功  PHASE=%d STATE=%d DEV=%d'
          % (rd(PHASE, 1), rd(STATE, 1), rd(DEV_STATE)))

    run_ticks(MAXT, '阶段1 boot 后')
    dump_log('boot')
    if PHASE6_CALLS:
        print('  ★ PHASE6 函数被调用:')
        for (lr, a0, a1) in PHASE6_CALLS:
            print('      LR=0x%08X r0=%d r1=%d' % (lr, a0, a1))

    # 阶段2：注入 F020 协议帧
    from proto_sim import ProtoSim
    print('\n[阶段2] 注入 F020 协议帧')
    LOG.clear()
    PHASE6_CALLS.clear()
    # 用 proto_sim 的帧构造（同一 fw）
    frame = ProtoSim.make_frame(1, list(build_body(350)))
    base = 0x20007070
    uc.mem_write(base, frame)
    wr(0x20001DC8, base + len(frame) - 3)
    sim.dev[0x40013400 + 0x10] = sim.dev.get(0x40013400 + 0x10, 0) | 1
    try:
        uc.mem_write(0x40013400 + 0x10,
                     struct.pack('<I', sim.dev[0x40013400 + 0x10]))
    except UcError:
        pass
    call(0x08034988, [1, base, len(frame)], limit=2000)
    wr(DEV_STATE, 1)
    call(0x0803D2D0, [0x200077F4 + 16], limit=3000)
    print('  注入后 PHASE=%d  光圈目标=%d' % (rd(PHASE, 1), rd(APERTURE_TGT, 2)))
    run_ticks(MAXT, '阶段2 注入后')
    dump_log('注入后')
    if PHASE6_CALLS:
        print('  ★ PHASE6 函数被调用:')
        for (lr, a0, a1) in PHASE6_CALLS:
            print('      LR=0x%08X r0=%d r1=%d' % (lr, a0, a1))

    print('\n' + '=' * 74)
    print('RESULT ph6_calls=%d log=%d phase=%d'
          % (len(PHASE6_CALLS), len(LOG), rd(PHASE, 1)))
    print('=' * 74)


def build_body(target, mode=3):
    p = bytearray(22)
    p[0] = 0x03
    p[1] = 0xEC
    v = (target + 0x1000) & 0xFFFF
    p[4] = v & 0xFF
    p[5] = v >> 8
    p[6] = v & 0xFF
    p[7] = v >> 8
    p[10] = 0x01
    p[12] = 0x01
    p[13] = mode & 0xFF
    p[15] = 0x10
    return bytes(p)


if __name__ == '__main__':
    main()
