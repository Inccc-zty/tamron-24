#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""t_ignite4.py — 第四把钥匙: 直接驱动 iris 命令三态机, 让上层光圈状态机真正跑起来

背景 (全部【反汇编】确认):
  0x08033776  "开始一次光圈动作" 的初始化序列
      末尾把 阶段码 [0x20008577] 置 6
  0x0803383A  iris 命令三态机, 状态在 [0x200083EC]
      state 0: send(dev1, 0x15) -> 读 [0x20008577], 需 == 6 -> state 1
      state 1: init -> state 2, 并 fallthrough 到 bl 0x08039E02
      state 2: 0x08039E02 返回 -3 则留 state 2, 否则 state 3
      state 3: 清理 -> send(dev5, 2)==1 则 iris_start 重新点火

  所以只要把 [0x20008577] 设成 6, 三态机就会走进 state 1 -> 0x08039E02。
  这是「不用解协议也能点火」的最短路径。

用法: python t_ignite4.py [fw.bin] [轮数]
"""
import struct
import sys
import lens_sim as L
from unicorn import *
from unicorn.arm_const import *

FW = sys.argv[1] if len(sys.argv) > 1 else 'fw_F051_ver03.bin'
ROUNDS = int(sys.argv[2]) if len(sys.argv) > 2 else 20

SAFE = 0x0802E41C          # 主循环安全点 (ldr r0,[pc,#0x104])
UPPER = 0x20007E70         # 上层光圈状态机控制块
PHASE = 0x20008577         # iris 命令阶段码
SM3 = 0x200083EC           # iris 命令三态机状态

sim = L.LensSim(FW, verbose=False, inject_iris=False)
uc = sim.uc
REGSAVE = [UC_ARM_REG_R4, UC_ARM_REG_R5, UC_ARM_REG_R6, UC_ARM_REG_R7,
           UC_ARM_REG_R8, UC_ARM_REG_R9, UC_ARM_REG_R10, UC_ARM_REG_R11,
           UC_ARM_REG_R12, UC_ARM_REG_LR, UC_ARM_REG_XPSR]

CNT = {}
STOP_AT_SAFE = [False]


def rd(addr, n=4):
    try:
        return int.from_bytes(uc.mem_read(addr, n), 'little')
    except UcError:
        return -1


def wr(addr, val, n=4):
    uc.mem_write(addr, val.to_bytes(n, 'little'))


def on_code(u, addr, size, user):
    if addr in CNT:
        CNT[addr] = CNT.get(addr, 0) + 1
    if addr == SAFE:
        STOP_AT_SAFE[0] = True
        u.emu_stop()


def arm(ranges_and_addrs):
    for a in ranges_and_addrs:
        if isinstance(a, tuple):
            uc.hook_add(UC_HOOK_CODE, on_code, begin=a[0], end=a[1])
        else:
            uc.hook_add(UC_HOOK_CODE, on_code, begin=a, end=a)


def step(n=2000):
    """跑一段; 若途中经过安全点会提前停"""
    STOP_AT_SAFE[0] = False
    pc = uc.reg_read(UC_ARM_REG_PC)
    try:
        uc.emu_start(pc | 1, 0, 0, n)
    except UcError as e:
        if e.errno not in (UC_ERR_READ_UNMAPPED, UC_ERR_WRITE_UNMAPPED,
                           UC_ERR_FETCH_UNMAPPED):
            return False
    sim.cycles += n
    # 固件轮询位: 每轮让「命令计数器」归零, 避免固件自己空转
    if uc.reg_read(UC_ARM_REG_PC) == 0x08049782:
        wr(0x200082D0 + 7, 0, 1)
    sim._refresh_devices()
    return True


def to_safe(lim=8000):
    for _ in range(lim):
        if uc.reg_read(UC_ARM_REG_PC) == SAFE:
            return True
        STOP_AT_SAFE[0] = False
        if not step(2000):
            break
        if STOP_AT_SAFE[0]:
            return True
    return False


def call(addr, args=(), limit=400, safe_ok=True):
    """带寄存器保护的手工调用 (踩坑: 污染 r4 会让主循环算出越界地址)"""
    keep = {r: uc.reg_read(r) for r in REGSAVE}
    for i, v in enumerate(args):
        uc.reg_write(UC_ARM_REG_R0 + i, v)
    ret = -1
    ok = False
    uc.reg_write(UC_ARM_REG_LR, SAFE | 1)
    uc.reg_write(UC_ARM_REG_PC, addr | 1)
    for _ in range(limit):
        STOP_AT_SAFE[0] = False
        if not step(1500):
            break
        if STOP_AT_SAFE[0]:
            ret = uc.reg_read(UC_ARM_REG_R0)
            ok = True
            break
    for r, v in keep.items():
        uc.reg_write(r, v)
    return ok, ret


def sh(msg):
    print('  ' + msg)


def main():
    # ---- 挂观测点 ----
    WATCH = [
        (0x0803383A, 'sm3'),          # iris 命令三态机
        (0x0803380C, 'sm3_run'),      # 三态表 run 项
        (0x08033776, 'start_iris'),   # "开始光圈动作"
        (0x08039E02, 'iris_cmd'),     # 上层命令处理器
        (0x08039F0A, 'upper_sm'),     # 上层状态机分派器
        (0x08034EFA, 'iris_evt'),     # iris 事件处理
        (0x08034ED0, 'iris_start'),
        (0x0804959A, 'cmd_sm'),       # 电机命令状态机
        (0x08049444, 'motor_task'),
        (0x0804970A, 'executor'),     # 执行器发包
        (0x0804CA96, 'irq40'),        # IRQ40 电机调度
    ]
    for a, nm in WATCH:
        CNT.setdefault(a, 0)
        uc.hook_add(UC_HOOK_CODE, on_code, begin=a, end=a)

    # ---- boot ----
    uc.reg_write(UC_ARM_REG_MSP, struct.unpack('<I', sim.fw[0:4])[0])
    uc.reg_write(UC_ARM_REG_PC, 0x08003450)
    uc.reg_write(UC_ARM_REG_XPSR, 0)
    if not to_safe():
        print('boot 失败')
        return
    print('boot 完成 PC=%08X' % uc.reg_read(UC_ARM_REG_PC))

    # ---- 绑定假设备 (让 device->send 走通) ----
    uc.mem_write(0x20001DE0, struct.pack('<I', 1))
    obj = bytearray(0x20)
    struct.pack_into('<H', obj, 0x04, 0x1000)
    struct.pack_into('<H', obj, 0x06, 0x1000)
    struct.pack_into('<H', obj, 0x0E, 7)
    uc.mem_write(0x20001E80, bytes(obj))
    print('绑定设备:', call(0x0803BED6, (0x20001E80,), limit=2000))

    print()
    print('=== 初始状态 ===')
    print('  阶段码 [0x20008577] = %d' % rd(PHASE, 1))
    print('  三态机 [0x200083EC] = %d' % rd(SM3))
    print('  上层状态 [0x20007E74] = 0x%02X' % rd(UPPER + 4, 1))

    print()
    print('=== 第 1 步: 把阶段码设成 6 (模拟 0x08033776 执行完) ===')
    wr(PHASE, 6, 1)
    wr(SM3, 0)          # 三态机回到 state 0
    print('  阶段码 = %d, 三态机 state = %d' % (rd(PHASE, 1), rd(SM3)))

    print()
    print('=== 第 2 步: 驱动三态机 0x0803383A ===')
    for k in range(ROUNDS):
        ph = rd(PHASE, 1)
        st = rd(SM3)
        ust = rd(UPPER + 4, 1)
        ok, ret = call(0x0803383A + 1, (), limit=600)
        nst = rd(SM3)
        print('  轮 %2d: 阶段=%-2d state %d->%d  ret=%-3d ok=%-5s 上层=0x%02X  '
              'cmd=%d upper=%d'
              % (k, ph, st, nst, ret, ok, rd(UPPER + 4, 1),
                 CNT.get(0x08039E02, 0), CNT.get(0x08039F0A, 0)))
        if rd(UPPER + 4, 1) not in (0, 0xFF):
            pass
        # 阶段码被固件自己改回 4 时, 重新喂 6 让它继续 (模拟主机重复下发)
        if rd(PHASE, 1) != 6:
            wr(PHASE, 6, 1)
        if CNT.get(0x08039F0A, 0) > 0:
            print('  *** 上层状态机点火成功, 继续自由跑 ***')
            break

    print()
    print('=== 第 3 步: 自由跑, 观察上层状态迁移 ===')
    seq = []
    last = rd(UPPER + 4, 1)
    n = 0
    while n < 200000:
        if not step(2000):
            break
        n += 2000
        cur = rd(UPPER + 4, 1)
        if cur != last:
            seq.append((n, cur))
            last = cur
        if rd(PHASE, 1) != 6 and CNT.get(0x08039F0A, 0) > 0:
            wr(PHASE, 6, 1)
        if len(seq) > 40:
            break
    print('  状态迁移: %s' % (', '.join('%d:0x%02X' % (a, b) for a, b in seq) or '无'))
    print('  终态 0x%02X' % rd(UPPER + 4, 1))

    print()
    print('=== 调用计数 ===')
    for a, nm in WATCH:
        print('  %-11s %d' % (nm, CNT.get(a, 0)))
    print('  R7(上层返回) = %d' % uc.reg_read(UC_ARM_REG_R7))


if __name__ == '__main__':
    main()
