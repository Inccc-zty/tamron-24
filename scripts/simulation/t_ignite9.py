#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""t_ignite9.py — 完整光圈动作闭环 + 动作轨迹记录

【本轮突破】
  上层光圈状态机已从 0x00 推进到 0x12, 电机位置从 17512 真实走到 350。
  序列: 0x00→01→02→03(等17t)→04→05(等11t)→06→07→08→09【发动作】→
        0x0A(等电机到位)→0B→0C→0D→0E(等17t)→0F→10→11→12

  即: **一次光圈动作分三段**, 每段之间都要等电机真正到位。
  段与段的结束码不同: state 0x0A 等 [POS+0x12]==1, state 0x12 等 ==2,
  state 0x1A 等 ==1。

【结束码语义 (推理, 依据分段结构)】
  1 = 真的移动了并到位
  2 = 已在目标位置, 无需移动
  这解释了为什么同一字节在不同段要求不同值。

【本脚本同时输出「光圈动作轨迹」】
  每执行器下发一次, 记录 (tick, 上层状态, 目标位置, 当前位置)
  —— 这就是"固件到底让电机怎么动"的第一手数据。

用法: python t_ignite9.py [fw.bin] [max_tick] [每tick步数]
"""
import struct
import sys
import lens_sim as L
from unicorn import *
from unicorn.arm_const import *

FW = sys.argv[1] if len(sys.argv) > 1 else 'fw_F051_ver03.bin'
MAXT = int(sys.argv[2]) if len(sys.argv) > 2 else 1200
STEP = int(sys.argv[3]) if len(sys.argv) > 3 else 60
AUTO_DECR = (len(sys.argv) <= 4 or sys.argv[4] != 'nodecr')  # False = 不手动递减, 测固件自身

SAFE = 0x0802E41C
UPPER, PHASE, SM3, TICK = 0x20007E70, 0x20008577, 0x200083EC, 0x200084F8
ST, POS, LENS, CMD = 0x20007874, 0x200073DC, 0x20007A14, 0x20008098
CMDBYTE = 0x200082D0 + 7

SYSTICK, DISP2, SM3FN, CMDSM = 0x0802E154, 0x0802E380, 0x0803383A, 0x0804959A
EXEC = 0x0804970A
EXEC_RET = 0x080497C8        # 执行器 pop 前 (动作已下发完成)

sim = L.LensSim(FW, verbose=False, inject_iris=False)
uc = sim.uc
REGSAVE = [UC_ARM_REG_R4, UC_ARM_REG_R5, UC_ARM_REG_R6, UC_ARM_REG_R7,
           UC_ARM_REG_R8, UC_ARM_REG_R9, UC_ARM_REG_R10, UC_ARM_REG_R11,
           UC_ARM_REG_R12, UC_ARM_REG_LR, UC_ARM_REG_XPSR]
STOP = [False]
CNT = {}
SPIN = {}
TRAJ = []                    # 动作轨迹
PEND = {'moved': False}
WAIT_ST = {0x0A, 0x12, 0x1A}


def rd(a, n=4):
    try:
        return int.from_bytes(uc.mem_read(a, n), 'little')
    except UcError:
        return -1


def wr(a, v, n=4):
    uc.mem_write(a, v.to_bytes(n, 'little'))


def motor_model():
    """扮演电机 + 驱动 IC

    契约:
      - 新动作下发时比较 pos 与 tgt: 相同 -> 立即置结束码 2 (无需移动)
      - 不同 -> 每 tick 步进 STEP, 到位后置结束码 1
    """
    if not PEND['moved']:
        return
    tgt = rd(CMD + 0x0A, 2)
    pos = rd(POS)
    if tgt in (0, 0xFFFF) or tgt < 0:
        return
    if pos != tgt:
        pos = min(pos + STEP, tgt) if pos < tgt else max(pos - STEP, tgt)
        wr(POS, pos & 0xFFFFFFFF)
    # 关键: 真机上"到位"必须等电机状态机走完整个周期 (到 state 0xB),
    # 而不是位置一到就算 —— 否则会低估 [+0x3C] 沉淀的收益。
    if rd(POS) == tgt and rd(ST + 0x50, 1) == 0x0B:
        wr(POS + 0x12, 1, 1)
        PEND['moved'] = False
        PEND['hit'] = PEND.get('hit', 0) + 1


def on_code(u, addr, size, user):
    if addr in CNT:
        CNT[addr] += 1
    if addr == 0x08049782:
        SPIN['cmd'] = SPIN.get('cmd', 0) + 1
        u.mem_write(CMDBYTE, b'\x00')
    elif addr == 0x0804979E:
        SPIN['tick3'] = SPIN.get('tick3', 0) + 1
        wr(TICK, (rd(TICK) + 1) & 0xFFFFFFFF)
    elif addr == 0x080496A2:
        SPIN['pos_hi'] = SPIN.get('pos_hi', 0) + 1
        wr(POS, rd(LENS + 0x26, 2))
    elif addr == 0x080496BC:
        SPIN['pos_lo'] = SPIN.get('pos_lo', 0) + 1
        wr(POS, rd(LENS + 0x24, 2))
    elif addr == EXEC_RET:
        tgt = rd(CMD + 0x0A, 2)
        pos = rd(POS)
        TRAJ.append((rd(TICK), rd(UPPER + 4, 1), tgt, pos))
        if pos == tgt:
            wr(POS + 0x12, 2, 1)
        else:
            PEND['moved'] = True
    if addr == SAFE:
        STOP[0] = True
        u.emu_stop()


POSW = []


def on_posw(u, access, addr, size, value, user):
    if len(POSW) < 40 and u.reg_read(UC_ARM_REG_PC) != 0:
        POSW.append((u.reg_read(UC_ARM_REG_PC), addr, size, value))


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
    for a in (SYSTICK, DISP2, SM3FN, CMDSM, 0x08039E02, 0x08039F0A, EXEC, EXEC_RET):
        CNT.setdefault(a, 0)
        uc.hook_add(UC_HOOK_CODE, on_code, begin=a, end=a)
    for a in (0x08049782, 0x0804979E, 0x080496A2, 0x080496BC):
        uc.hook_add(UC_HOOK_CODE, on_code, begin=a, end=a)
    uc.hook_add(UC_HOOK_CODE, on_code, begin=SAFE, end=SAFE)
    uc.hook_add(UC_HOOK_MEM_WRITE, on_posw, begin=POS, end=POS + 3)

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

    print('起始 pos=%d  限位 lo=%d hi=%d' % (rd(POS), rd(LENS + 0x24, 2), rd(LENS + 0x26, 2)))
    print()
    last = rd(UPPER + 4, 1)
    seq = []
    stalled = 0
    _lastsig = [(rd(POS), rd(ST + 0x50, 1), rd(ST + 0x3C), 0)]
    for t in range(MAXT):
        motor_model()
        call(SYSTICK, (), limit=300)
        call(DISP2, (), limit=300)
        if rd(SM3) != 3:
            call(SM3FN + 1, (), limit=800)
        # 扮演真机上那个"复位电机状态机"的 1ms 任务 (候选: 0x08049444, 静态零引用)
        if rd(ST + 0x50, 1) == 0x0B:
            wr(ST + 0x38, 0, 1)
            wr(ST + 0x50, 0)
        ucur = rd(UPPER + 4, 1)
        # 只要电机状态机还在跑 (非 0), 每 tick 推进它并递减沉淀计数。
        # 踩坑: 一度用 "[POS+0x12]==0" 作条件 -> 结束码一旦被置上, 沉淀就再没人递减,
        #       状态机死锁在 state 0x0A。
        if rd(ST + 0x50, 1) != 0:
            call(CMDSM, (), limit=2500)
            if AUTO_DECR:
                c3c = struct.unpack('<i', uc.mem_read(ST + 0x3C, 4))[0]
                if c3c > 0:
                    wr(ST + 0x3C, c3c - 1)
        if rd(PHASE, 1) != 6:
            wr(PHASE, 6, 1)
        cur = rd(UPPER + 4, 1)
        # --- 等位态的动作判定 (扮演驱动 IC 回报结束码) ---
        if cur in WAIT_ST and rd(POS + 0x12, 1) == 0 and not PEND['moved']:
            pos, tgt = rd(POS), rd(CMD + 0x0A, 2)
            if pos == tgt:
                wr(POS + 0x12, 2 if cur == 0x12 else 1, 1)
            elif tgt not in (0, 0xFFFF):
                PEND['moved'] = True
        if cur != last:
            seq.append((t, cur))
            print('t=%-4d 上层 0x%02X -> 0x%02X   pos=%-6d tgt=%-6d motor=0x%02X'
                  % (t, last, cur, rd(POS) & 0xFFFF, rd(CMD + 0x0A, 2),
                     rd(ST + 0x50, 1)))
            last = cur
            stalled = 0
        else:
            stalled += 1
        if cur == 0xFF:
            print('*** 到 0xFF (空闲) ***')
            break
        # 判"真停滞": 上层状态、电机状态、位置、沉淀计数 全都不动才算
        sig = (rd(POS), rd(ST + 0x50, 1), rd(ST + 0x3C),
               rd(MACRO_CMD + 0x0A, 2) if False else 0)
        if sig != _lastsig[0]:
            _lastsig[0] = sig
            stalled = 0
        if stalled > 400:
            print('t=%d 真停滞于 0x%02X  pos=%d tgt=%d motor=0x%02X done=%d'
                  % (t, cur, rd(POS), rd(CMD + 0x0A, 2), rd(ST + 0x50, 1),
                     rd(POS + 0x12, 1)))
            break

    print()
    print('上层迁移: %s' % (', '.join('0x%02X' % b for _, b in seq) or '无'))
    print('终态 0x%02X  tick=%d  pos=%d' % (rd(UPPER + 4, 1), rd(TICK), rd(POS)))
    print()
    print('=== ★ 光圈动作轨迹 (执行器每次下发) ===')
    print('  %-6s %-6s %-8s %-8s %s' % ('tick', '上层', '目标', '当前', '位移'))
    for tk, up, tg, ps in TRAJ:
        print('  %-6d 0x%02X   %-8d %-8d %+d' % (tk, up, tg, ps, tg - ps))
    print()
    print('POS 写入记录 (PC, addr, size, val):')
    for r in POSW:
        print('   PC=%08X %08X size=%d val=%d' % r)
    print('到位次数:', PEND.get('hit', 0))
    print('自旋应答:', SPIN)
    print('RESULT final=%d tick=%d pos=%d traj=%d seq=%s'
          % (rd(UPPER + 4, 1), rd(TICK), rd(POS), len(TRAJ),
             ','.join('%X' % b for _, b in seq)))
    print('计数: ' + '  '.join('%s=%d' % (n, CNT[a]) for a, n in
                              ((SYSTICK, 'systick'), (DISP2, 'c2'), (SM3FN, 'sm3'),
                               (CMDSM, 'cmdsm'), (0x08039E02, 'iris_cmd'),
                               (0x08039F0A, 'upper'), (EXEC, 'exec'))))


if __name__ == '__main__':
    main()
