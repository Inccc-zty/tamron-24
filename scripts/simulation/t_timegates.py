#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""t_timegates.py — 全固件时间门普查: 哪些「等 N tick」真的在一次光圈动作的关键路径上

做法:
  1. 静态扫出所有「bl get_tick(0x0802E192) 之后紧跟 cmp #N (N>=4)」的位置 —— 42 处
  2. 把这些 cmp 地址全部挂 CODE hook, 跑一遍完整点火闭环 (t_ignite9 的流程)
  3. 命中次数 > 0 的, 就是关键路径上的时间门, 才是提速候选

注意: 上层光圈状态机 0x08039F0A 内部的 9 处 (17/11) 不会出现在静态扫描里,
      因为它用的是入口传进来的 r8, 不是每次重读 tick。那 9 处已单独确认。

用法: python t_timegates.py [fw.bin]
"""
import struct
import sys
from capstone import *
import lens_sim as L
from unicorn import *
from unicorn.arm_const import *

FW = sys.argv[1] if len(sys.argv) > 1 else 'fw_F051_ver03.bin'
SAFE = 0x0802E41C
UPPER, PHASE, SM3, TICK = 0x20007E70, 0x20008577, 0x200083EC, 0x200084F8
ST, POS, LENS, CMD = 0x20007874, 0x200073DC, 0x20007A14, 0x20008098
CMDBYTE = 0x200082D0 + 7
SYSTICK, DISP2, SM3FN, CMDSM = 0x0802E154, 0x0802E380, 0x0803383A, 0x0804959A
EXEC, EXEC_RET = 0x0804970A, 0x080497C8

BASE = 0x08000000


def static_scan():
    """静态扫出所有 get_tick 后的时间比较"""
    fw = open(FW, 'rb').read()
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS)
    md.skipdata = True
    ins = list(md.disasm(fw, BASE))
    out = []
    for k, i in enumerate(ins):
        if i.mnemonic.startswith('bl') and i.op_str.strip() == '#0x802e192':
            for j in range(k + 1, min(k + 28, len(ins))):
                x = ins[j]
                if x.mnemonic.startswith('cmp') and '#' in x.op_str:
                    try:
                        n = int(x.op_str.split('#')[-1], 16)
                    except ValueError:
                        break
                    if n >= 4:
                        out.append((x.address, x.mnemonic, x.op_str, n))
                    break
    return out


GATES = static_scan()

sim = L.LensSim(FW, verbose=False, inject_iris=False)
uc = sim.uc
REGSAVE = [UC_ARM_REG_R4, UC_ARM_REG_R5, UC_ARM_REG_R6, UC_ARM_REG_R7,
           UC_ARM_REG_R8, UC_ARM_REG_R9, UC_ARM_REG_R10, UC_ARM_REG_R11,
           UC_ARM_REG_R12, UC_ARM_REG_LR, UC_ARM_REG_XPSR]
STOP = [False]
HIT = {}
PEND = {'moved': False}
WAIT_ST = {0x0A, 0x12, 0x1A}


def rd(a, n=4):
    try:
        return int.from_bytes(uc.mem_read(a, n), 'little')
    except UcError:
        return -1


def wr(a, v, n=4):
    uc.mem_write(a, v.to_bytes(n, 'little'))


def on_gate(u, addr, size, user):
    HIT[addr] = HIT.get(addr, 0) + 1


def on_code(u, addr, size, user):
    if addr == 0x08049782:
        u.mem_write(CMDBYTE, b'\x00')
    elif addr == 0x0804979E:
        wr(TICK, (rd(TICK) + 1) & 0xFFFFFFFF)
    elif addr == 0x080496A2:
        wr(POS, rd(LENS + 0x26, 2))
    elif addr == 0x080496BC:
        wr(POS, rd(LENS + 0x24, 2))
    elif addr == EXEC_RET:
        tgt, pos = rd(CMD + 0x0A, 2), rd(POS)
        if pos == tgt:
            wr(POS + 0x12, 2, 1)
        else:
            PEND['moved'] = True
    if addr == SAFE:
        STOP[0] = True
        u.emu_stop()


def motor_model():
    if not PEND['moved']:
        return
    tgt = rd(CMD + 0x0A, 2)
    if tgt in (0, 0xFFFF) or tgt < 0:
        return
    pos = rd(POS)
    if pos != tgt:
        pos = min(pos + 1000, tgt) if pos < tgt else max(pos - 1000, tgt)
        wr(POS, pos & 0xFFFFFFFF)
    if rd(POS) == tgt and rd(ST + 0x50, 1) == 0x0B:
        wr(POS + 0x12, 1, 1)
        PEND['moved'] = False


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


def main():
    print('静态扫出 %d 处「get_tick 后 cmp #N」时间门' % len(GATES))
    for a, mn, ops, n in GATES:
        HIT[a] = 0
        uc.hook_add(UC_HOOK_CODE, on_gate, begin=a, end=a)
    for a in (0x08049782, 0x0804979E, 0x080496A2, 0x080496BC, EXEC_RET):
        uc.hook_add(UC_HOOK_CODE, on_code, begin=a, end=a)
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

    wr(ST + 0x14, 1)
    wr(ST + 0x18, 0)
    wr(ST + 0x50, 1)
    wr(ST + 0x10, 10)
    wr(PHASE, 6, 1)
    wr(SM3, 0)

    seq = []
    last = rd(UPPER + 4, 1)
    for t in range(900):
        motor_model()
        call(SYSTICK, (), limit=300)
        call(DISP2, (), limit=300)
        if rd(SM3) != 3:
            call(SM3FN + 1, (), limit=800)
        if rd(CMDBYTE):
            wr(CMDBYTE, 0, 1)
        if rd(ST + 0x50, 1) == 0x0B:
            wr(ST + 0x38, 0, 1)
            wr(ST + 0x50, 0)
        cur = rd(UPPER + 4, 1)
        if cur in WAIT_ST and rd(POS + 0x12, 1) == 0 and not PEND['moved']:
            pos, tgt = rd(POS), rd(CMD + 0x0A, 2)
            if pos == tgt:
                wr(POS + 0x12, 2 if cur == 0x12 else 1, 1)
            elif tgt not in (0, 0xFFFF):
                PEND['moved'] = True
        if rd(ST + 0x50, 1) != 0:
            call(CMDSM, (), limit=2500)
            c3c = struct.unpack('<i', uc.mem_read(ST + 0x3C, 4))[0]
            if c3c > 0:
                wr(ST + 0x3C, c3c - 1)
        if rd(PHASE, 1) != 6:
            wr(PHASE, 6, 1)
        cur = rd(UPPER + 4, 1)
        if cur != last:
            seq.append(cur)
            last = cur
        if cur == 0x1D:
            break

    print('跑完: 上层终态 0x%02X, 序列 %d 段, tick=%d'
          % (rd(UPPER + 4, 1), len(seq), rd(TICK)))
    print()
    hit = [(a, mn, ops, n, HIT[a]) for a, mn, ops, n in GATES if HIT[a] > 0]
    miss = [(a, n) for a, mn, ops, n in GATES if HIT[a] == 0]
    print('=== 关键路径上的时间门 (%d 处) ===' % len(hit))
    print('  %-10s %-10s %-14s %6s %6s' % ('地址', '指令', '操作数', 'tick', '命中'))
    for a, mn, ops, n, c in sorted(hit, key=lambda x: -x[4]):
        print('  %08X   %-10s %-14s %6d %6d' % (a, mn, ops, n, c))
    print()
    print('=== 不在关键路径 (%d 处) ===' % len(miss))
    print('  ' + ', '.join('%08X(%d)' % (a, n) for a, n in miss))


if __name__ == '__main__':
    main()
