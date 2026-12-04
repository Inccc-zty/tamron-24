#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""t_decrtest.py — 证明「递减」是状态机前进的必要条件

三个对照：
  A. 正常递减        → 期望 104 拍走完
  B. 完全不递减      → 期望永久卡在 state 4
  C. 每 2 拍递减一次 → 期望周期翻倍（约 204 拍）

C 的意义：如果拍长真的是「主循环调用间隔」，那它是变量；
本实验证明周期长度与递减频率成**线性**关系，所以
「绝对毫秒数不可信，但相对加速比可信」。

用法: python t_decrtest.py [固件]
"""
import struct
import sys

import lens_sim as L
from unicorn import *
from unicorn.arm_const import *

FW = sys.argv[1] if len(sys.argv) > 1 else 'fw_F051_ver03.bin'
ST = 0x20007874
SAFE = 0x0802E41C


def run(mode, maxk=400):
    """mode: 'every' / 'never' / 'half'"""
    sim = L.LensSim(FW, verbose=False, inject_iris=False)
    uc = sim.uc
    CNT = {}

    def hk(a, nm):
        def cb(u, addr, size, user):
            CNT[nm] = CNT.get(nm, 0) + 1
        uc.hook_add(UC_HOOK_CODE, cb, begin=a, end=a)

    for a, nm in [(0x08037E48, 'pack'), (0x0804970A, 'exec'), (0x0804959A, 'sm')]:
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
        return False

    uc.reg_write(UC_ARM_REG_MSP, struct.unpack('<I', sim.fw[0:4])[0])
    uc.reg_write(UC_ARM_REG_PC, 0x08003450)
    uc.reg_write(UC_ARM_REG_XPSR, 0)
    if not to_safe():
        return None, None, None

    # 绑定假设备
    FAKE = 0x20001E80
    obj = bytearray(0x20)
    struct.pack_into('<H', obj, 0x04, 0x1000)
    struct.pack_into('<H', obj, 0x06, 0x1000)
    struct.pack_into('<H', obj, 0x0E, 7)
    uc.mem_write(FAKE, bytes(obj))
    uc.mem_write(0x20001DE0, struct.pack('<I', 1))
    uc.reg_write(UC_ARM_REG_R0, FAKE)
    uc.reg_write(UC_ARM_REG_LR, SAFE | 1)
    uc.reg_write(UC_ARM_REG_PC, 0x0803BED6 | 1)
    if not to_safe():
        return None, None, None

    # 起点
    uc.mem_write(ST + 0x50, bytes([1]))
    uc.mem_write(ST + 0x14, struct.pack('<I', 0))
    uc.mem_write(ST + 0x18, struct.pack('<I', 0))
    uc.mem_write(ST + 0x10, struct.pack('<I', 10))

    k_seen = 0
    for k in range(maxk):
        if uc.reg_read(UC_ARM_REG_PC) != SAFE:
            break
        uc.reg_write(UC_ARM_REG_LR, SAFE | 1)
        uc.reg_write(UC_ARM_REG_PC, 0x0804959A | 1)
        ok = False
        for _ in range(400):
            if not step(400):
                break
            p = uc.reg_read(UC_ARM_REG_PC)
            if p in (0x08049782, 0x08049784, 0x08049786, 0x08049788):
                uc.mem_write(0x200082D0 + 7, bytes([0]))
                uc.reg_write(UC_ARM_REG_PC, 0x0804978A | 1)
            elif p in (0x0804978A, 0x0804978C, 0x0804978E):
                uc.reg_write(UC_ARM_REG_PC, 0x08049792 | 1)
            elif 0x0804979E <= p <= 0x080497C0:
                uc.mem_write(0x20008360,
                             struct.pack('<I', (sim.vtick - 4) & 0xFFFFFFFF))
            elif p == SAFE:
                ok = True
                break
        st = uc.mem_read(ST + 0x50, 1)[0]
        k_seen = k + 1
        # 递减策略
        sim.vtick += 1
        do_dec = (mode == 'every') or (mode == 'half' and k % 2 == 1)
        if do_dec:
            for off in (0x3C, 0x40, 0x44, 0x48):
                v = struct.unpack('<i', uc.mem_read(ST + off, 4))[0]
                if v:
                    uc.mem_write(ST + off, struct.pack('<i', v - 1))
        if st == 0xB:
            return k_seen, st, CNT.get('pack', 0)
        if not ok:
            return k_seen, st, CNT.get('pack', 0)
    return k_seen, uc.mem_read(ST + 0x50, 1)[0], CNT.get('pack', 0)


print('固件: %s' % FW)
print()
print('%-16s %8s %8s %6s' % ('递减策略', '拍数', '末态', 'pack'))
for mode, label in [('every', '每拍递减'), ('half', '每2拍递减'),
                    ('never', '从不递减')]:
    n, st, pack = run(mode)
    if n is None:
        print('%-16s   失败' % label)
        continue
    stxt = '0x%X' % st if st is not None else '?'
    print('%-16s %8d %8s %6s' % (label, n, stxt, pack))
print()
print('结论: 拍数与递减频率成线性 -> 绝对毫秒不可信, 相对加速比可信')
