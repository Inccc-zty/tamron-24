#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""t_initchain_probe.py — 动态打点：boot 期 init 链是否真跑到 iris_start

【要回答的问题】子 Agent 静态发现一条固件内部 init 链：
  fn@0x08033776 →(两道自检)→ iris_start bl 0x08034ED0
  fn@0x0803383A 状态机(subtype 0/2/3) → 0x080338EC → bl 0x08034ED0
  但三者全固件无静态调用者/函数指针 ⇒ 可达性 unknown。
  历史结论"boot 期 iris_start 0 次"可能只是仿真没跑到该链。

【判别】boot 全程 hook 这些地址，打印命中次数与时序：
  - 0x08033776 / 0x0803383A / 0x080338EC / 0x08034ED0(iris_start)
  - 两道自检 0x0802E046 / 0x0802DFF4 的返回值
  - one-shot 0x200083F0 / 窗口起点 0x20007E78 / 状态 0x20007E74 随时间
  - 触发增强：模拟"厂商串自检通过"（prewrite field[2] MRON 串）后再跑一遍，看链是否解锁

【不修改老文件】直接用 lens_sim.LensSim 从头跑 boot（to_safe），只加只读 hook。

用法: python t_initchain_probe.py [--seed]
"""
import struct
import sys
from unicorn import UC_HOOK_CODE
from unicorn.arm_const import UC_ARM_REG_PC, UC_ARM_REG_R0, UC_ARM_REG_MSP, UC_ARM_REG_XPSR
import lens_sim as L

FW = 'fw_F051_ver03.bin'
WATCH = {
    0x08033776: 'fn_init_33776',
    0x0803383A: 'fn_sm_3383A',
    0x080338EC: 'fn_call_338EC',
    0x08034ED0: 'iris_start',
    0x0802E046: 'gate_2E046',
    0x0802DFF4: 'gate_2DFF4',
    0x08039FB0: 'winstamp_39FB0',
    0x08039E6C: 'setFF_39E6C',
    0x08039E74: 'setFF_39E74',
}


def main():
    seed = '--seed' in sys.argv
    sim = L.LensSim(FW, verbose=False, inject_iris=False)
    uc = sim.uc
    hits = {}
    tick_log = []

    def on_code(u, addr, size, user):
        hits[addr] = hits.get(addr, 0) + 1
        if addr == 0x08039FB0 or addr == 0x08034ED0:
            tick_log.append((addr, u.reg_read(UC_ARM_REG_R0)))

    for a in WATCH:
        uc.hook_add(UC_HOOK_CODE, on_code, begin=a, end=a)

    # boot：复用与 t_stack_bench 相同的 to_safe 逻辑
    SAFE = 0x0802E41C
    uc.reg_write(UC_ARM_REG_MSP, struct.unpack('<I', sim.fw[0:4])[0])
    uc.reg_write(UC_ARM_REG_PC, 0x08003450)
    uc.reg_write(UC_ARM_REG_XPSR, 0)

    if seed:
        # 厂商串自检：field[2] @0x20001E80+2*32 = 0x20001EC0 写 ROM 串
        with open(FW, 'rb') as f:
            rom = f.read()
        s = rom[0x0804DF20 - 0x08000000:0x0804DF20 - 0x08000000 + 14]
        uc.mem_write(0x20001EC0, s)
        print('[seed] 厂商串已写 field[2]:', s)

    # 跑 boot（用 run 的 chunk 机制直到进主循环；限制总指令）
    sim.chunk = 2000
    sim.run(max_cycles=400000)
    cur_pc = uc.reg_read(UC_ARM_REG_PC)

    print('=== boot 后 init 链命中 ===')
    for a, n in WATCH.items():
        print('  %08X %-16s : %d' % (a, n, hits.get(a, 0)))
    print('  终态 PC=%08X  状态[0x20007E74]=%d  one-shot[0x200083F0]=%d'
          % (cur_pc,
             int.from_bytes(uc.mem_read(0x20007E74, 1), 'little'),
             int.from_bytes(uc.mem_read(0x200083F0, 4), 'little')))
    print('  关键事件 r0:', [(hex(a), v) for a, v in tick_log[:10]])


if __name__ == '__main__':
    main()
