#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""t_pollflag.py — 查「开机忙等轮询」的标志字节 0x200083D0

【机理（已反汇编确认）】
  0x08046ABC: sl = 0
  0x08046AC0: cmp sl, #0x190          ; 外层轮数上限 = 400
  0x08046AC4: bge → 退出
  0x08046AC6: ldr r5, [0x200083D0]    ; r5 = 指针
  0x08046AC8: ldr r1, [0x08045CEF]
  0x08046ACC: bl 0x0803147A           ; 读一次设备
  ...
  0x08046AD0: str r0, [r5]            ; 写回状态字节
  0x08046AD4: cmp r0, #0
  0x08046AD6: bne → 退出（成功）
  否则：内层 1000×4 = 4000 次空转（bl 0x0802E5B0）
  0x08046B02: sl += 1 → 继续下一轮

  ⇒ 「等 [0x200083D0] 指向的字节变成非0」，最多 400 轮 × 4000 空转 = 160 万次。

【本脚本】
  1. 查 0x200083D0 的值 → 指向哪个 RAM 地址
  2. 查那个字节在 boot 后的值
  3. 查 0x0803147A 干了什么（是不是读硬件应答）
  4. 查 0x200083D0 的写者（谁设置这个指针）

用法: python t_pollflag.py
"""
import struct

from proto_sim import ProtoSim
from unicorn import UC_HOOK_CODE

FW = 'fw_F051_ver03.bin'
POLLPTR = 0x200083D0
READER = 0x0803147A


def main():
    ps = ProtoSim(FW)
    assert ps.boot(), 'boot 失败'
    uc = ps.uc
    rd = ps.rd

    print('=' * 74)
    print('1) 0x200083D0 的值与指向')
    print('=' * 74)
    p = rd(POLLPTR)
    print('  [0x200083D0] = 0x%08X' % p)
    if 0x20000000 <= p < 0x20010000:
        print('  → 指向 RAM 0x%08X，该字节值 = %d' % (p, rd(p, 1)))
        for d in range(-2, 8):
            print('     0x%08X = %d' % (p + d, rd(p + d, 1)))
    else:
        print('  → 不是 RAM 指针（ROM 或 0）')

    print('\n%s' % ('=' * 74))
    print('2) hook 0x0803147A：看它被调时 r0/r1、以及结果写到哪里')
    print('=' * 74)
    from unicorn.arm_const import UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2

    log = []

    def on_code(u, addr, size, user):
        if addr == READER:
            log.append((u.reg_read(UC_ARM_REG_R0), u.reg_read(UC_ARM_REG_R1),
                        u.reg_read(UC_ARM_REG_R2)))

    uc.hook_add(UC_HOOK_CODE, on_code, begin=READER, end=READER)

    # 直接调一次 0x0803147A(1, [0x08045CEF]) 看看
    ok, ret = ps.call(READER, (1, rd(0x08045CEF)), limit=3000)
    print('  直接调 0x0803147A(1, 0x%08X): ok=%s ret=%s' % (rd(0x08045CEF),
                                                          ok, ret))
    print('  调用后 [0x200083D0] = 0x%08X' % rd(POLLPTR))
    if 0x20000000 <= rd(POLLPTR) < 0x20010000:
        print('  指向字节值 = %d' % rd(rd(POLLPTR), 1))
    if log:
        print('  hook 命中 %d 次，前 3: %s' % (len(log), log[:3]))

    print('\n%s' % ('=' * 74))
    print('3) 0x200083D0 的写者（静态扫描）')
    print('=' * 74)
    print('  见 t_writers.py 0x200083D0')


if __name__ == '__main__':
    main()
