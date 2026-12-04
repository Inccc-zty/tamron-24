#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""t_ramp.py — 决定性实验: 快模式(模式位=1)到底走多远?

【要回答的问题】
  位移公式: 位置 = [+0x10C] x [+0x114] x 步索引 / [+0x110]
  步索引 [+0xC0] 每 tick +[+0x124], 封顶 [+0xBC] = 步数 (0x08036E14)
  系数只由参数表初始化写入, 与模式位无关。
  模式位把步数从 35 砍到 5 (0x0803A678)。

  => 若步索引封顶就是最终位置, 快模式只会走 1/7 的路, v6 补丁致命。
  => 但固件自己在两端就用快模式, 必有原因。本脚本把真相挖出来。

【方法】
  真实运动链 (静态追出):
    0x080334B0 iris设备tick → 若 [0x20006DD4+4]!=0 → 0x080363E2 运动任务
      → 0x08036448 → 若 [+8]==1 → 0x08036748 斜坡推进 (一次性)
  仿真里每 tick 强制 [+4]=1 / [+8]=1 并调 0x080334B0, 让真实斜坡跑起来,
  逐 tick 记录步索引与位置字段。

用法: python t_ramp.py [fw.bin] [max_tick] [目标位置]
"""
import struct
import sys
import lens_sim as L
from unicorn import *
from unicorn.arm_const import *

FW = sys.argv[1] if len(sys.argv) > 1 else 'fw_F051_ver03.bin'
MAXT = int(sys.argv[2]) if len(sys.argv) > 2 else 400
TGT = int(sys.argv[3]) if len(sys.argv) > 3 and sys.argv[3].isdigit() else 350

SAFE = 0x0802E41C
UPPER, PHASE, SM3, TICK = 0x20007E70, 0x20008577, 0x200083EC, 0x200084F8
ST, POS, LENS, CMD = 0x20007874, 0x200073DC, 0x20007A14, 0x20008098
APER = 0x20006DD4
IRIS_TICK = 0x080334B0        # iris 设备 tick (门控 [+4])
CMDBYTE = 0x200082D0 + 7
SYSTICK, DISP2, SM3FN, CMDSM = 0x0802E154, 0x0802E380, 0x0803383A, 0x0804959A
EXEC_RET = 0x080497C8

sim = L.LensSim(FW, verbose=False, inject_iris=False)
uc = sim.uc
REGSAVE = [UC_ARM_REG_R4, UC_ARM_REG_R5, UC_ARM_REG_R6, UC_ARM_REG_R7,
           UC_ARM_REG_R8, UC_ARM_REG_R9, UC_ARM_REG_R10, UC_ARM_REG_R11,
           UC_ARM_REG_R12, UC_ARM_REG_LR, UC_ARM_REG_XPSR]
STOP = [False]
PEND = {'moved': False}
WAIT_ST = {0x0A, 0x12, 0x1A}
LOG = []
RAMP_CALLS = [0]


def rd(a, n=4):
    try:
        return int.from_bytes(uc.mem_read(a, n), 'little')
    except UcError:
        return -1


def wr(a, v, n=4):
    uc.mem_write(a, v.to_bytes(n, 'little'))


def s32(v):
    return v - (1 << 32) if v >= (1 << 31) else v


def on_code(u, addr, size, user):
    if addr == 0x08036480:            # bl 0x08036748 (斜坡推进)
        RAMP_CALLS[0] += 1
    elif addr == 0x08049782:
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
    """电机物理模型: 把 [POS] 推向 CMD 目标 (与 t_ignite9 相同口径)"""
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


def snap():
    return {
        'mode': rd(APER + 0x10, 2),
        'act': s32(rd(APER + 0x04, 1)) if False else rd(APER + 0x04, 1),
        'req': rd(APER + 0x08),
        'pos': s32(rd(APER + 0x2C)),
        'tgt': s32(rd(APER + 0x20)),
        'steps': rd(APER + 0xBC),
        'sidx': rd(APER + 0xC0),
        'out': rd(APER + 0xC4),
        'dist': rd(APER + 0xCC),
        'A': rd(APER + 0x10C), 'B': rd(APER + 0x114), 'C': rd(APER + 0x110),
        'act1': rd(APER + 0x11C),
        'ptick': rd(APER + 0x124),
        'rem': rd(APER + 0x130),
        'cap2': rd(APER + 0x138),
        'base': rd(APER + 0x108),
    }


def main():
    for a in (0x08036480, 0x08049782, 0x0804979E, 0x080496A2, 0x080496BC, EXEC_RET):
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

    print('目标 = %d (真机中间档 → 固件自己走慢模式)' % TGT)
    print('斜坡推进调用点 = 0x08036480 (bl 0x08036748)')
    print()

    last = rd(UPPER + 4, 1)
    seq = []
    stalled = 0
    for t in range(MAXT):
        wr(0x20002780 + 0x20, TGT, 2)     # 维持目标字段
        motor_model()
        call(SYSTICK, (), limit=300)
        call(DISP2, (), limit=300)
        if rd(SM3) != 3:
            call(SM3FN + 1, (), limit=800)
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
            wr(PHASE, 6, 1)      # 修 bug: 曾误写 wr(PHASE,1) 4字节, 覆写后续3字节且条件永真

        # ★ 强制跑真实运动任务: [+4]=激活, [+8]=斜坡请求
        before = RAMP_CALLS[0]
        wr(APER + 0x04, 1, 1)
        wr(APER + 0x08, 1)
        call(IRIS_TICK, (), limit=800)
        ramped = RAMP_CALLS[0] - before

        s = snap()
        LOG.append((t, rd(UPPER + 4, 1), ramped, s))
        cur = rd(UPPER + 4, 1)
        if cur != last:
            seq.append(cur)
            print('t=%-4d 上层 0x%02X -> 0x%02X  mode=%d steps=%-3d sidx=%-5d '
                  'out=%-7d pos=%-7d dist=%-7d A=%d B=%d C=%d act1=%d ptick=%d'
                  % (t, last, cur, s['mode'], s['steps'], s['sidx'], s['out'],
                     s['pos'], s['dist'], s['A'], s['B'], s['C'], s['act1'], s['ptick']))
            last = cur
            stalled = 0
        else:
            stalled += 1
        if cur == 0x1D:
            break
        if stalled > 500:
            print('t=%d 停滞于 0x%02X' % (t, cur))
            break

    print()
    fin = snap()
    print('斜坡推进总次数 = %d' % RAMP_CALLS[0])
    print('终态: 上层=0x%02X  mode=%d  steps=%d  sidx=%d  out=%d  pos=%d'
          % (rd(UPPER + 4, 1), fin['mode'], fin['steps'], fin['sidx'],
             fin['out'], fin['pos']))
    if fin['C']:
        print('位置公式 A*B*sidx/C = %d*%d*%d/%d = %d'
              % (fin['A'], fin['B'], fin['sidx'], fin['C'],
                 (fin['A'] * fin['B'] * fin['sidx']) // fin['C']))
    print()
    print('=== 步索引轨迹 (每次变化) ===')
    prev = None
    for t, up, ramped, s in LOG:
        if s['sidx'] != prev:
            print('  t=%-4d 上层0x%02X ramp=%d steps=%-3d sidx=%-6d out=%-8d pos=%-8d ptick=%d rem=%d'
                  % (t, up, ramped, s['steps'], s['sidx'], s['out'], s['pos'],
                     s['ptick'], s['rem']))
            prev = s['sidx']
    print()
    print('RESULT final=%d mode=%d steps=%d sidx=%d out=%d pos=%d ramps=%d'
          % (rd(UPPER + 4, 1), fin['mode'], fin['steps'], fin['sidx'],
             fin['out'], fin['pos'], RAMP_CALLS[0]))


if __name__ == '__main__':
    main()
