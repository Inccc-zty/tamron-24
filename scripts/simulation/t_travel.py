#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""t_travel.py — 决定性实验: 强制快模式(模式位=1)会不会减少光圈总行程?

【为什么做这个实验】
  0x08036E40 的位移公式:
      位置 = [+0x10C] x [+0x114] x 步索引 / [+0x110]
  步索引 ([+0xC0]) 的上限就是 [+0xBC] = 步数 (0x08036E14 处封顶)。
  而系数 +0x10C/+0x114/+0x110 只由参数表初始化 0x08039BAA/BB6/BB0 写入,
  与模式位无关。

  => 若模式位把步数从 35 砍到 5, 而系数不变, 则最终位置只有 1/7,
     光圈根本走不到目标! 这个补丁就是致命的。

  但固件自己在两端(全开/全闭)就用快模式, 说明必有补偿机制。
  本脚本把补偿机制找出来: 逐 tick 记录运动控制块全部关键字段,
  对比慢模式(目标=中间值)与快模式(补丁强制)的实际位置轨迹。

用法: python t_travel.py [fw.bin] [max_tick] [目标位置]
"""
import struct
import sys
import lens_sim as L
from unicorn import *
from unicorn.arm_const import *

FW = sys.argv[1] if len(sys.argv) > 1 else 'fw_F051_ver03.bin'
MAXT = int(sys.argv[2]) if len(sys.argv) > 2 else 900
TGT = int(sys.argv[3]) if len(sys.argv) > 3 and sys.argv[3].isdigit() else 350

SAFE = 0x0802E41C
UPPER, PHASE, SM3, TICK = 0x20007E70, 0x20008577, 0x200083EC, 0x200084F8
ST, POS, LENS, CMD = 0x20007874, 0x200073DC, 0x20007A14, 0x20008098
APER = 0x20006DD4          # 光圈状态块 (运动控制)
MODE = APER + 0x10         # 模式位
CMDBYTE = 0x200082D0 + 7
SYSTICK, DISP2, SM3FN, CMDSM = 0x0802E154, 0x0802E380, 0x0803383A, 0x0804959A
EXEC_RET = 0x080497C8

# 运动控制块关键字段
F = {
    'mode':  0x10,   # 模式位 (快=1 / 慢=0)
    'pos':   0x2C,   # 光圈当前位置
    'cur':   0xAC,   # 速度计算用当前位置
    'steps': 0xBC,   # 步数上限 (迭代次数)
    'sidx':  0xC0,   # 步索引 (累加值)
    'dist':  0xCC,   # 总距离
    'cA':    0x10C,  # 位移公式系数 A
    'cB':    0x114,  # 位移公式系数 B
    'cC':    0x110,  # 位移公式除数 C
    'act':   0x11C,  # 激活标志 (直接模式)
    'ptick': 0x124,  # 每步 tick
    'total': 0x128,  # 总量 (20)
    'cap2':  0x138,  # 上限2
    'lim':   0x120,  # 直接模式限幅
    'base':  0x108,  # 基准位置
}

sim = L.LensSim(FW, verbose=False, inject_iris=False)
uc = sim.uc
REGSAVE = [UC_ARM_REG_R4, UC_ARM_REG_R5, UC_ARM_REG_R6, UC_ARM_REG_R7,
           UC_ARM_REG_R8, UC_ARM_REG_R9, UC_ARM_REG_R10, UC_ARM_REG_R11,
           UC_ARM_REG_R12, UC_ARM_REG_LR, UC_ARM_REG_XPSR]
STOP = [False]
PEND = {'moved': False}
WAIT_ST = {0x0A, 0x12, 0x1A}
LOG = []          # 逐 tick 运动块快照
POSW = []         # [+0x2C] 位置写入记录 (PC, 值, mode, base, feedback)
MODER = []        # 模式位 [+0x10] 读取记录 (PC)


def on_moder(u, access, addr, size, value, user):
    if len(MODER) < 200:
        MODER.append(u.reg_read(UC_ARM_REG_PC))


def on_posw(u, access, addr, size, value, user):
    if len(POSW) < 60:
        POSW.append((u.reg_read(UC_ARM_REG_PC), value,
                     rd(APER + 0x10, 2),
                     rd(0x20007A14 + 0x1C),
                     rd(0x200073DC + 0x7C)))


def rd(a, n=4):
    try:
        return int.from_bytes(uc.mem_read(a, n), 'little')
    except UcError:
        return -1


def wr(a, v, n=4):
    uc.mem_write(a, v.to_bytes(n, 'little'))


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


def snap():
    return {k: rd(APER + o) for k, o in F.items()}


def main():
    for a in (0x08049782, 0x0804979E, 0x080496A2, 0x080496BC, EXEC_RET):
        uc.hook_add(UC_HOOK_CODE, on_code, begin=a, end=a)
    uc.hook_add(UC_HOOK_MEM_WRITE, on_posw, begin=APER + 0x2C, end=APER + 0x2F)
    uc.hook_add(UC_HOOK_MEM_READ, on_moder, begin=APER + 0x10, end=APER + 0x13)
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

    print('目标位置 = %d (中间档位 → 固件自己会走慢模式)' % TGT)
    print('起始: %s' % {k: v for k, v in snap().items() if k in
                        ('mode', 'pos', 'steps', 'sidx', 'dist', 'cA', 'cB', 'cC', 'total')})
    print()

    last = rd(UPPER + 4, 1)
    seq = []
    stalled = 0
    last_snap = None
    for t in range(MAXT):
        wr(0x20002780 + 0x20, TGT, 2)     # 维持目标字段 (真机由机身命令填)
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
        s = snap()
        LOG.append((t, rd(UPPER + 4, 1), s))
        cur = rd(UPPER + 4, 1)
        if cur != last:
            seq.append(cur)
            print('t=%-4d 上层 0x%02X -> 0x%02X  mode=%d steps=%-3d sidx=%-4d '
                  'pos=%-6d dist=%-7d A=%d B=%d C=%d act=%d'
                  % (t, last, cur, s['mode'], s['steps'], s['sidx'],
                     s['pos'], s['dist'], s['cA'], s['cB'], s['cC'], s['act']))
            last = cur
            stalled = 0
        else:
            stalled += 1
        if cur == 0x1D:
            break
        sig = (s['sidx'], s['steps'], s['pos'], s['dist'], rd(ST + 0x50, 1))
        if sig != last_snap:
            last_snap = sig
            stalled = 0
        if stalled > 500:
            print('t=%d 停滞于 0x%02X' % (t, cur))
            break

    print()
    fin = snap()
    print('终态: 上层=0x%02X 光圈位置=%d  步数上限=%d  步索引=%d  距离=%d'
          % (rd(UPPER + 4, 1), fin['pos'], fin['steps'], fin['sidx'], fin['dist']))
    print('公式系数: A=%d B=%d C=%d  => 理论最大位置 = A*B*steps/C = %d'
          % (fin['cA'], fin['cB'], fin['cC'],
             (fin['cA'] * fin['cB'] * fin['steps']) // fin['cC'] if fin['cC'] else -1))

    # 找出步索引与位置的变化段
    print()
    print('=== 步索引/位置 变化段 (前 24 段) ===')
    prev = None
    shown = 0
    for t, up, s in LOG:
        key = (s['sidx'], s['steps'])
        if key != prev and shown < 24:
            print('  t=%-4d 上层0x%02X steps=%-3d sidx=%-5d pos=%-6d dist=%-7d act=%d ptick=%d'
                  % (t, up, s['steps'], s['sidx'], s['pos'], s['dist'], s['act'], s['ptick']))
            prev = key
            shown += 1

    # 理论位置 vs 实际位置
    print()
    print('=== 位置对账 (取最后 5 个不同 sidx) ===')
    seen = {}
    for t, up, s in LOG:
        seen[s['sidx']] = (t, up, s)
    for sidx in sorted(seen)[-5:]:
        t, up, s = seen[sidx]
        theo = (s['cA'] * s['cB'] * sidx) // s['cC'] if s['cC'] else -1
        print('  sidx=%-5d t=%-4d 理论位置=%-8d 实际pos=%-8d 一致=%s'
              % (sidx, t, theo, s['pos'], '是' if theo == s['pos'] else '否'))

    print()
    print('=== [+0x2C] 位置写入记录 (PC, 写入值, mode, base, feedback) ===')
    for pc, v, m, b, fb in POSW:
        print('  PC=%08X  值=%-12d mode=%d base=%-10d feedback=%d (0x%08X)'
              % (pc, v - (1 << 32) if v >= (1 << 31) else v, m, b, fb, fb))
    print()
    print('=== 模式位 [+0x10] 读者 (PC 去重) ===')
    from collections import Counter
    c = Counter(MODER)
    for pc, n in sorted(c.items()):
        print('  PC=%08X  读 %d 次' % (pc, n))
    print('  共 %d 个不同读者' % len(c))
    print()
    print('RESULT final=%d tick=%d pos=%d steps=%d sidx=%d mode=%d seq=%s'
          % (rd(UPPER + 4, 1), rd(TICK), fin['pos'], fin['steps'], fin['sidx'],
             fin['mode'], ','.join('%X' % b for b in seq)))


if __name__ == '__main__':
    main()
