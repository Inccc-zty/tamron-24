#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""t_enc.py — 真实运动闭环: 编码器反馈 + 固件自跑斜坡

【要解决什么】
  t_ignite9.py 的「电机到位」是 Python 契约伪造 (直接写 POS 置结束码),
  固件自己的运动斜坡 0x08036748 一行都没跑 ([+0xC0] 全程 0)。

【根因 (本轮实证)】
  0x08036292 移动启动: 慢模式目标 [+0x20] = conv([0x200073DC+0x70])
  而 0x200073DC+0x70 (编码器累加器) 无人写, 恒 0x40000000
  → conv = (0x40000000-0x40000000)>>9 = 0 → 目标恒 0、距离恒 0 → 斜坡无事可做

【本脚本做什么】
  1. 建模编码器累加器: 每 tick 写 [0x200073DC+0x70] = 0x40000000 + (model_pos<<9)
     (单位: 512 累加 = 1 位置单位, 0x0803A62E)
  2. 每 tick 喂 [+8]=1 (斜坡单步请求, 固件从不自写)
  3. 新动作 tick 脉冲 [+0x159]=1 → 固件自己的 0x0803A72C 转出 [+0x0D]
     (失败则 fallback 直接写 [+0x0D])
  4. 结束码改由固件自报 [+0x149] 驱动, 不再用 Python 位置判定
  5. 电机模型: hook 0x08036C68 捕获 (方向, 幅度) → model_pos += sign*mag*K
     K=0 为开环 (先验证斜坡跑起来), K>0 为闭环 (验证到位)

用法:
  python t_enc.py [fw.bin] [max_tick] [目标] [K] [--contract]
    目标 = 光圈目标字段 [0x20002780+0x20] (350=中间档慢模式; 0/65535=两端快模式)
    K    = 每 PWM 幅度单位的位置增量 (0=开环)
"""
import struct
import sys
import lens_sim as L
from unicorn import *
from unicorn.arm_const import *

FW = sys.argv[1] if len(sys.argv) > 1 else 'fw_F051_ver03.bin'
MAXT = int(sys.argv[2]) if len(sys.argv) > 2 else 900
TGT = int(sys.argv[3]) if len(sys.argv) > 3 and sys.argv[3].lstrip('-').isdigit() else 350
K = float(sys.argv[4]) if len(sys.argv) > 4 and sys.argv[4].replace('.', '').isdigit() else 0.0
BOOT_MAG = 300               # bootstrap 首阵 PWM 幅度 (0..999)
CONTRACT = '--contract' in sys.argv

SAFE = 0x0802E41C
UPPER, PHASE, SM3, TICK = 0x20007E70, 0x20008577, 0x200083EC, 0x200084F8
ST, POS, LENS, CMD = 0x20007874, 0x200073DC, 0x20007A14, 0x20008098
APER = 0x20006DD4                # 光圈运动控制块
ENC = POS + 0x70                 # 编码器累加器 (0x08035F78 维护, 中心 0x40000000)
CMDBYTE = 0x200082D0 + 7

SYSTICK, DISP2, SM3FN, CMDSM = 0x0802E154, 0x0802E380, 0x0803383A, 0x0804959A
IRIS_TICK = 0x080334B0           # iris 设备 tick (门控 [+4]!=0)
EXEC, EXEC_RET = 0x0804970A, 0x080497C8
PWM = 0x08036C68                 # 驱动 IC 命令 (r0=方向, r1=幅度)
RAMP_CALL = 0x08036480           # bl 0x08036748

ENC_CENTER = 0x40000000
ENC_SHIFT = 9                    # 512 累加单位 = 1 位置单位
MODEL_POS0 = 17512               # 初始电机位置 (0x0804D03C+0x74 基准)

sim = L.LensSim(FW, verbose=False, inject_iris=False)
uc = sim.uc
REGSAVE = [UC_ARM_REG_R4, UC_ARM_REG_R5, UC_ARM_REG_R6, UC_ARM_REG_R7,
           UC_ARM_REG_R8, UC_ARM_REG_R9, UC_ARM_REG_R10, UC_ARM_REG_R11,
           UC_ARM_REG_R12, UC_ARM_REG_LR, UC_ARM_REG_XPSR]
STOP = [False]
CNT = {}
SPIN = {}
PEND = {'moved': False, 'hit': 0}
WAIT_ST = {0x0A, 0x12, 0x1A}
TRAJ = []

# 闭环状态
model_pos = [float(MODEL_POS0)]
last_pwm = [0, 0]                # (方向, 幅度)
PWM_HIST = []                    # (tick, 方向, 幅度)
ENC_WRITERS = []                 # 编码器被谁写
ramp_calls = [0]
new_move_pending = [False]
used_fallback = [False]
arrived_by_fw = [False]
LOG = []
WAIT_TICKS = [0]                # 上层在等位态 0x0A/0x12/0x1A 停留的 tick 数
B8_PEAK = [0]


def rd(a, n=4):
    try:
        return int.from_bytes(uc.mem_read(a, n), 'little')
    except UcError:
        return -1


def wr(a, v, n=4):
    uc.mem_write(a, int(v).to_bytes(n, 'little'))


def s32(v):
    return v - (1 << 32) if v >= (1 << 31) else v


def conv(enc_val):
    """0x0803A62E: (x - 0x40000000) >> 9  算术右移"""
    return s32((enc_val - ENC_CENTER) & 0xFFFFFFFF) >> ENC_SHIFT \
        if False else (s32(enc_val) - ENC_CENTER) >> ENC_SHIFT


def on_code(u, addr, size, user):
    CNT[addr] = CNT.get(addr, 0) + 1
    if addr == PWM:
        last_pwm[0] = u.reg_read(UC_ARM_REG_R0)
        last_pwm[1] = u.reg_read(UC_ARM_REG_R1)
        if len(PWM_HIST) < 4000:
            PWM_HIST.append((rd(TICK), last_pwm[0], last_pwm[1]))
    elif addr == RAMP_CALL:
        ramp_calls[0] += 1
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
        TRAJ.append((rd(TICK), rd(UPPER + 4, 1), tgt, pos))
        if pos == tgt:
            wr(POS + 0x12, 2, 1)
        else:
            PEND['moved'] = True
            new_move_pending[0] = True
    if addr == SAFE:
        STOP[0] = True
        u.emu_stop()


def motor_integrate():
    """电机模型: 以 PWM 幅度为速率, 朝指令逻辑位置 [+0x2C] 逼近 (速率受限伺服)

    实证依据:
      - 0x080362EE 写 [+0xCC] = |[+0xC8]| = |目标变化量| (不是跟踪误差!)
      - 0x08036D20 要求 [+0xCC]>=1 才推进斜坡 => 编码器必须真的在变
      - 0x08035F78 每 tick 把 [+0x70] 重置为 [+0x84]|0x40000000,
        所以编码器必须在调用 IRIS_TICK **之前**写入才能被固件读到
    方向语义 (2/3 各对应驱动 IC 哪个通道) 无数据手册无法可靠解读,
    故用"朝指令位置逼近"的方向无关模型, PWM 幅度作为速率。
    """
    mag = last_pwm[1]
    if K == 0 or mag == 0:
        return
    cmd = s32(rd(APER + 0x2C))          # 指令逻辑位置
    err = cmd - model_pos[0]
    if err == 0:
        return
    step = mag * K
    if err > 0:
        model_pos[0] = min(model_pos[0] + step, cmd)
    else:
        model_pos[0] = max(model_pos[0] - step, cmd)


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
        'act': rd(APER + 0x04, 1),
        'req': rd(APER + 0x0D, 1),
        'init': rd(APER + 0x0C, 1),
        'p159': rd(APER + 0x159, 1),
        'pos': s32(rd(APER + 0x2C)),
        'tgt': s32(rd(APER + 0x20)),
        'steps': rd(APER + 0xBC),
        'sidx': rd(APER + 0xC0),
        'out': rd(APER + 0xC4),
        'dist': rd(APER + 0xCC),
        'rem': rd(APER + 0xAC),
        'A': rd(APER + 0x10C), 'B': rd(APER + 0x114), 'C': rd(APER + 0x110),
        'act1': rd(APER + 0x11C),
        'ptick': rd(APER + 0x124),
        'cap2': rd(APER + 0x138),
        'b8': s32(rd(APER + 0xB8)),
        'f8': s32(rd(APER + 0xF8)),
        'arr': rd(APER + 0x149, 1),
        'act1': rd(APER + 0x11C),
        'remf': rd(APER + 0x130),
        'c0': rd(APER + 0x0C, 1),
        'd0': rd(APER + 0x0D, 1),
        'p159': rd(APER + 0x159, 1),
        'enc': rd(ENC),
        'mp': model_pos[0],
    }


def main():
    DIAG = [PWM, RAMP_CALL, 0x08049782, 0x0804979E, 0x080496A2, 0x080496BC,
            EXEC, EXEC_RET, 0x08036292, 0x08036748,
            0x08039D6A,   # 位置命令回调
            0x08039D30,   # [+0x0C]=1 置位
            0x0803A72C,   # [+0x159]->[+0x0D]
            0x08036D94,   # 追赶分支
            0x08036D20,   # 正常/减速分支
            0x08036604,   # 到位检查
            0x080365DC,   # 自然到位
            0x08036B16,   # 斜坡 init 链
            0x08036306,   # rem 写入
            0x08036DE2,   # sidx 更新
            0x0803A6D4,   # 模式判定+初始位置
            0x08036504,   # bootstrap PWM
            0x080365DC]   # 清 [+0x0D]
    for a in DIAG:
        CNT.setdefault(a, 0)
        uc.hook_add(UC_HOOK_CODE, on_code, begin=a, end=a)
    uc.hook_add(UC_HOOK_CODE, on_code, begin=SAFE, end=SAFE)

    def on_encw(u, access, addr, size, value, user):
        if len(ENC_WRITERS) < 40:
            ENC_WRITERS.append((u.reg_read(UC_ARM_REG_PC), value))

    uc.hook_add(UC_HOOK_MEM_WRITE, on_encw, begin=ENC, end=ENC + 3)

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
    wr(SM3, 0)
    # 播种编码器在机械中心 (conv=0): [+0x2C] 从 0 开始累积指令增量,
    # [+0x20]=conv(enc) 跟随电机实际位置, 两者之差就是跟踪误差。
    wr(ENC, ENC_CENTER)
    model_pos[0] = 0.0

    print('fw=%s  目标=%d  K=%s  模式=%s' % (FW, TGT, K, '契约' if CONTRACT else '闭环'))
    print('编码器初值 = 0x%08X  (conv=%d)' % (rd(ENC), conv(rd(ENC))))
    print()

    last = rd(UPPER + 4, 1)
    seq = []
    stalled = 0
    lastsig = None
    for t in range(MAXT):
        # --- 1. 电机模型 (编码器在步骤 11 前写入, 见下) ---
        motor_integrate()

        # --- 2-4. 主循环三件套 ---
        call(SYSTICK, (), limit=300)
        call(DISP2, (), limit=300)
        if rd(SM3) != 3:
            call(SM3FN + 1, (), limit=800)

        # --- 5. 电机状态机复位任务 ---
        if rd(ST + 0x50, 1) == 0x0B:
            wr(ST + 0x38, 0, 1)
            wr(ST + 0x50, 0)

        ucur = rd(UPPER + 4, 1)

        # --- 6. 上层等位态结束码 ---
        if ucur in WAIT_ST and rd(POS + 0x12, 1) == 0:
            if CONTRACT:
                pos, tgt = rd(POS), rd(CMD + 0x0A, 2)
                if pos == tgt:
                    wr(POS + 0x12, 2 if ucur == 0x12 else 1, 1)
                elif tgt not in (0, 0xFFFF):
                    PEND['moved'] = True
            else:
                # 闭环: 由固件自报到位 [+0x149] 驱动
                if rd(APER + 0x149, 1) == 1:
                    wr(POS + 0x12, 2 if ucur == 0x12 else 1, 1)
                    arrived_by_fw[0] = True

        # --- 7. 命令状态机 ---
        if rd(ST + 0x50, 1) != 0:
            call(CMDSM, (), limit=2500)
            c3c = struct.unpack('<i', uc.mem_read(ST + 0x3C, 4))[0]
            if c3c > 0:
                wr(ST + 0x3C, c3c - 1)

        # --- 8. PHASE (修 bug 后的正确写法) ---
        if rd(PHASE, 1) != 6:
            wr(PHASE, 6, 1)

        # --- 9. 维持目标字段 (参数装载/模式位输入) ---
        wr(0x20002780 + 0x20, TGT, 2)

        # --- 10. 新移动 bootstrap (一次性) ---
        # 实证: 0x0803A72C 要 [+0x159]==1 才转 [+0x0D], 而它只被 0x08039C84 调,
        # 0x08039C84 只被 0x08039D6A 调, 0x08039D6A 全程只跑 1 次 (状态机卡住不再分发)
        # => 必须直接喂 bootstrap 三件套, 让 0x08036504 发首阵 PWM 把编码器推动,
        #    之后 [+0xCC]=|Δtarget|>0, 斜坡 0x08036D20 才能推进 sidx。
        if new_move_pending[0]:
            new_move_pending[0] = False
            wr(APER + 0x159, 1, 1)      # 新动作标志 (固件语义)
            wr(APER + 0x14F, 1, 1)      # 命令码 -> 0x08036504 选方向2(减)
            wr(APER + 0x154, BOOT_MAG)  # 幅度
            wr(APER + 0x158, 1, 1)
            wr(APER + 0x0D, 1, 1)       # 新移动请求 (fallback: 直接置位)

        # --- 11. 运动任务 + 斜坡 ---
        # 编码器必须在这里写: 固件 0x08035F78 会在 DISP2 期间重置 [+0x70],
        # 而 0x08036292(移动启动)/0x08036266(采样) 都在 IRIS_TICK 内读它。
        wr(ENC, (ENC_CENTER + (int(model_pos[0]) << ENC_SHIFT)) & 0xFFFFFFFF)
        if rd(APER + 0x04, 1) != 0:
            wr(APER + 8, 1)                       # 斜坡单步请求
            call(IRIS_TICK, (), limit=800)
            # fallback: 若 [+0x159] 没能转出 [+0x0D], 直接喂
            if new_move_pending[0] is False and rd(APER + 0x0D, 1) == 0:
                if PEND['moved'] and rd(APER + 0x159, 1) == 0 and not used_fallback[0]:
                    pass

        s = snap()
        LOG.append((t, ucur, s))
        if ucur in WAIT_ST:
            WAIT_TICKS[0] += 1
        if abs(s['b8']) > abs(B8_PEAK[0]):
            B8_PEAK[0] = s['b8']

        cur = rd(UPPER + 4, 1)
        if cur != last:
            seq.append(cur)
            print('t=%-4d 上层 0x%02X -> 0x%02X  mode=%d steps=%-3d sidx=%-5d '
                  'rem=%-7d pos=%-7d tgt=%-7d b8=%-7d arr=%d ramp=%d'
                  % (t, last, cur, s['mode'], s['steps'], s['sidx'], s['rem'],
                     s['pos'], s['tgt'], s['b8'], s['arr'], ramp_calls[0]))
            last = cur
            stalled = 0
        else:
            stalled += 1
        if cur == 0x1D:
            break
        sig = (s['sidx'], s['steps'], s['rem'], s['b8'], rd(ST + 0x50, 1))
        if sig != lastsig:
            lastsig = sig
            stalled = 0
        if stalled > 500:
            print('t=%d 停滞于 0x%02X' % (t, cur))
            break

    # ================= 结果与 G1-G8 断言 =================
    fin = snap()
    print()
    print('=== 总览 ===')
    print('上层终态 0x%02X  序列 %d 段  tick=%d' % (rd(UPPER + 4, 1), len(seq), rd(TICK)))
    print('斜坡调用(0x08036480) = %d   移动启动(0x08036292) = %d   PWM(0x08036C68) = %d'
          % (ramp_calls[0], CNT.get(0x08036292, 0), CNT.get(PWM, 0)))
    print('到位由固件自报: %s   结束码[POS+0x12]=%d'
          % (arrived_by_fw[0], rd(POS + 0x12, 1)))
    print()
    print('=== 运动块终值 ===')
    for k in ('mode', 'steps', 'sidx', 'out', 'rem', 'pos', 'tgt', 'dist',
              'A', 'B', 'C', 'act1', 'ptick', 'cap2', 'b8', 'f8', 'arr'):
        print('  %-6s = %d' % (k, fin[k]))
    print('  编码器 = 0x%08X (conv=%d)  model_pos=%d'
          % (fin['enc'], conv(fin['enc']), int(model_pos[0])))
    print()
    print('=== 光圈动作轨迹 ===')
    for tk, up, tg, ps in TRAJ:
        print('  tick=%-5d 上层0x%02X 目标=%-7d 当前=%-7d 位移=%+d' % (tk, up, tg, ps, tg - ps))

    # G1-G8
    print()
    print('=== G1-G8 断言 ===')
    act_ticks = sum(1 for t, u, s in LOG if s['act'] != 0)
    sidx_vals = [s['sidx'] for t, u, s in LOG]
    climbs = 0
    prev = None
    for v in sidx_vals:
        if prev is not None and v > prev:
            climbs += 1
        prev = v
    rem_first = next((s['rem'] for t, u, s in LOG if s['rem'] > 0), 0)
    # 相关性: [+0x20] 与 model_pos
    pairs = [(s['tgt'], s['mp']) for t, u, s in LOG if s['tgt'] != 0 or s['mp'] != 0]
    corr = 0.0
    if len(pairs) > 10:
        n = len(pairs)
        mx = sum(p[0] for p in pairs) / n
        my = sum(p[1] for p in pairs) / n
        cov = sum((p[0] - mx) * (p[1] - my) for p in pairs)
        vx = sum((p[0] - mx) ** 2 for p in pairs) ** 0.5
        vy = sum((p[1] - my) ** 2 for p in pairs) ** 0.5
        corr = cov / (vx * vy) if vx > 0 and vy > 0 else 0.0
    checks = [
        ('G1 斜坡真在跑', ramp_calls[0] > 0,
         '调用 %d 次 / 激活 %d tick' % (ramp_calls[0], act_ticks)),
        ('G2 步索引推进', max(sidx_vals) > 2,
         '峰值 sidx=%d, 终值=%d, 步数上限=%d' % (max(sidx_vals), fin['sidx'], fin['steps'])),
        ('G3 剩余收敛', rem_first > 0 and fin['rem'] < max(rem_first, 1),
         '首帧=%d 终值=%d' % (rem_first, fin['rem'])),
        ('G4 行程非零', fin['b8'] != 0,
         '[+0xB8] 终值=%d' % fin['b8']),
        ('G5 到位由固件自报', arrived_by_fw[0] or fin['arr'] == 1,
         'arr=%d, 自报=%s' % (fin['arr'], arrived_by_fw[0])),
        ('G6 29态不回归', len(seq) >= 20, '序列 %d 段' % len(seq)),
        ('G7 真闭环(目标跟编码器)', abs(corr) > 0.9,
         'corr([+0x20], model_pos)=%.3f' % corr),
        ('G8 无重启抖动', climbs <= len(seq) * 3,
         'sidx 递增 %d 次 / %d 段' % (climbs, len(seq))),
    ]
    npass = 0
    for name, ok, detail in checks:
        print('  %s %-24s %s' % ('✓' if ok else '✗', name, detail))
        if ok:
            npass += 1
    print('  通过 %d/8' % npass)

    print()
    from collections import Counter
    dc = Counter(d for _, d, m in PWM_HIST)
    mc = Counter()
    for _, d, m in PWM_HIST:
        mc[(d, m // 100 * 100)] += 1
    print('=== PWM 方向分布 ===')
    for d, n in sorted(dc.items()):
        print('  方向 %d : %d 次' % (d, n))
    print('  (方向,幅度档) 分布:', dict(sorted(mc.items())[:12]))
    print('=== 编码器 [0x%08X] 被写记录 ===' % ENC)
    for pc, v in ENC_WRITERS[:12]:
        print('  PC=%08X 值=0x%08X (conv=%d)' % (pc, v, conv(v)))
    print()
    print('=== 诊断计数 ===')
    names = {0x08039D6A: '位置命令回调', 0x08039D30: '[+0x0C]=1', 0x0803A72C: '159->0D',
             0x08036D94: '追赶0x08036D94', 0x08036D20: '正常0x08036D20',
             0x08036604: '到位检查', 0x080365DC: '自然到位',
             0x08036B16: '斜坡init链', 0x08036306: 'rem写入', 0x08036DE2: 'sidx更新',
             0x0803A6D4: '模式判定0xA6D4', 0x08036504: 'bootstrap PWM',
             0x080365DC: '清0D'}
    for a, n in names.items():
        print('  %-16s %d' % (n, CNT.get(a, 0)))
    print()
    print('RESULT final=%d tick=%d mode=%d steps=%d sidx=%d b8=%d arr=%d '
          'ramp=%d pwm=%d seq=%s'
          % (rd(UPPER + 4, 1), rd(TICK), fin['mode'], fin['steps'], fin['sidx'],
             fin['b8'], fin['arr'], ramp_calls[0], CNT.get(PWM, 0),
             ','.join('%X' % b for b in seq)))
    print('RESULT2 pos=%d mp=%d wait=%d b8peak=%d tgt=%d'
          % (fin['pos'], int(model_pos[0]), WAIT_TICKS[0], B8_PEAK[0], fin['tgt']))


if __name__ == '__main__':
    main()
