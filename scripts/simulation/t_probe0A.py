#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""t_probe0A.py — 抠开 state 0x0A 的卡点: [r6+0x12] 是什么, 谁该把它置 1"""
import struct
import sys
import lens_sim as L
from unicorn import *
from unicorn.arm_const import *

FW = sys.argv[1] if len(sys.argv) > 1 else 'fw_F051_ver03.bin'
SAFE = 0x0802E41C
UPPER = 0x20007E70
PHASE = 0x20008577
SM3 = 0x200083EC
TICK = 0x200084F8
SYSTICK, DISP2, SM3FN = 0x0802E154, 0x0802E380, 0x0803383A
PROBE = 0x0803A0BE     # state 0x0A 入口
DISPATCH = 0x08039F0A
CALLER = 0x08039EB6    # 调分派器的地方

sim = L.LensSim(FW, verbose=False, inject_iris=False)
uc = sim.uc
REGSAVE = [UC_ARM_REG_R4, UC_ARM_REG_R5, UC_ARM_REG_R6, UC_ARM_REG_R7,
           UC_ARM_REG_R8, UC_ARM_REG_R9, UC_ARM_REG_R10, UC_ARM_REG_R11,
           UC_ARM_REG_R12, UC_ARM_REG_LR, UC_ARM_REG_XPSR]
STOP = [False]
HITS = []


def rd(addr, n=4):
    try:
        return int.from_bytes(uc.mem_read(addr, n), 'little')
    except UcError:
        return -1


def wr(addr, val, n=4):
    uc.mem_write(addr, val.to_bytes(n, 'little'))


def on_code(u, addr, size, user):
    if addr == PROBE and len(HITS) < 6:
        HITS.append((u.reg_read(UC_ARM_REG_R4), u.reg_read(UC_ARM_REG_R5),
                     u.reg_read(UC_ARM_REG_R6), u.reg_read(UC_ARM_REG_R7),
                     u.reg_read(UC_ARM_REG_R8)))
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
    uc.hook_add(UC_HOOK_CODE, on_code, begin=PROBE, end=PROBE)
    uc.hook_add(UC_HOOK_CODE, on_code, begin=SAFE, end=SAFE)
    uc.reg_write(UC_ARM_REG_MSP, struct.unpack('<I', sim.fw[0:4])[0])
    uc.reg_write(UC_ARM_REG_PC, 0x08003450)
    uc.reg_write(UC_ARM_REG_XPSR, 0)
    assert to_safe(), 'boot 失败'
    uc.mem_write(0x20001DE0, struct.pack('<I', 1))
    obj = bytearray(0x20)
    struct.pack_into('<H', obj, 0x04, 0x1000)
    struct.pack_into('<H', obj, 0x06, 0x1000)
    struct.pack_into('<H', obj, 0x0E, 7)
    uc.mem_write(0x20001E80, bytes(obj))
    call(0x0803BED6, (0x20001E80,))

    wr(PHASE, 6, 1)
    wr(SM3, 0)
    last = rd(UPPER + 4, 1)
    for t in range(200):
        call(SYSTICK, (), limit=300)
        call(DISP2, (), limit=300)
        if rd(SM3) != 3:
            call(SM3FN + 1, (), limit=600)
        if rd(PHASE, 1) != 6:
            wr(PHASE, 6, 1)
        cur = rd(UPPER + 4, 1)
        if cur != last:
            print('t=%3d 上层 0x%02X -> 0x%02X' % (t, last, cur))
            last = cur
        if cur == 0x0A:
            print('到达 state 0x0A, 继续跑 3 轮观察')
            for _ in range(3):
                call(SYSTICK, (), limit=300)
                call(DISP2, (), limit=300)
                call(SM3FN + 1, (), limit=600)
                if rd(PHASE, 1) != 6:
                    wr(PHASE, 6, 1)
            break

    print()
    print('=== state 0x0A 分支命中的寄存器 ===')
    for r4, r5, r6, r7, r8 in HITS:
        print('  r4=%08X r5=%08X r6=%08X r7=%08X r8=%08X' % (r4, r5, r6, r7, r8))
        if 0x20000000 <= r6 < 0x20010000:
            print('    [r6] = %08X' % rd(r6))
            for off in range(0, 0x20, 4):
                print('    [r6+%02X] = %08X' % (off, rd(r6 + off)))
    if HITS:
        r6 = HITS[-1][2]
        print()
        print('  [r6+0x12] 字节 = %d  (需要 == 1)' % rd(r6 + 0x12, 1))
        print('  r6 的 +0x10/+0x11/+0x13: %d %d %d'
              % (rd(r6 + 0x10, 1), rd(r6 + 0x11, 1), rd(r6 + 0x13, 1)))

    print()
    print('上层终态 0x%02X  tick=%d' % (rd(UPPER + 4, 1), rd(TICK)))


if __name__ == '__main__':
    main()
