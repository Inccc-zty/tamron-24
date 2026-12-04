#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""t_devans2.py — 用「设备读 hook」模拟应答，目标零伪造点火

【设备读 0x0803147A 的真实语义（已反汇编确认）】
    r5 = [表 + ch*0x24 + 0x14]           期望计数
    for r6 in 0..3:
        if [表 + ch*0x24 + 0x12] != 2: break     未应答 → 退出
        if r5 != [表 + ch*0x24 + 0x14]: break     计数变了 → 退出
        [表 + ch*0x24 + 0x12] = 3                 标记已消费
        [表 + ch*0x24 + 0x14] += 1                计数递增
  ⇒ 它是「消费计数器」。设备芯片靠中断把 [+0x12] 置 2，固件消费后改 3。
  ⇒ 仿真模型：每次读之前把 [+0x12] 重置为 2。

【本脚本】两条路并行试：
  路 A：hook 0x0803147A，返回一个非 0 值（模拟"读到了数据"），并阻止它写 [0x20008573]
  路 B：在调用 0x0803147A 之前把 [+0x12]=2（用 hook 在入口写）

用法: python t_devans2.py
"""
import struct

from proto_sim import ProtoSim
from unicorn import UC_HOOK_CODE
from unicorn.arm_const import UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2

FW = 'fw_F051_ver03.bin'
DEVTBL = 0x2000734C
STRIDE = 0x24
CH = 1
DEVREAD = 0x0803147A
DEVREQ = 0x08031616
POLLPTR = 0x200083D0
PERMIT = 0x20008573
HSM = 0x08048D52
CLS1_P6 = 0x08033777
PHASE = 0x20008577
S89 = 0x20008589
S8A = 0x2000858A
IRIS_START = 0x08034ED0
UPPER = 0x08039F0A
FIELD_BASE = 0x20001E80


def run(mode):
    ps = ProtoSim(FW)
    assert ps.boot(), 'boot 失败'
    uc = ps.uc
    rd = ps.rd
    hit = {'iris': 0, 'up': 0, 'read': 0}
    base = DEVTBL + CH * STRIDE

    def on_code(u, addr, size, user):
        if addr == DEVREAD:
            hit['read'] += 1
            if mode == 'A':
                # 模拟「读到了数据」：直接返回 1，绕过计数逻辑
                u.reg_write(UC_ARM_REG_R0, 1)
                u.reg_write(UC_ARM_REG_PC, 0x080314FA | 1)  # 跳到函数尾
            elif mode == 'B':
                # 让 [+0x12] 重新变成 2（模拟设备又应答了一次）
                ps.wr(base + 0x12, 2, 1)
        elif addr == IRIS_START:
            hit['iris'] += 1
        elif addr == UPPER:
            hit['up'] += 1

    for a in (DEVREAD, IRIS_START, UPPER):
        uc.hook_add(UC_HOOK_CODE, on_code, begin=a, end=a)

    ps.wr(base + 0x12, 2, 1)
    ps.wr(0x20008400, 0, 1)
    ps.wr(POLLPTR, 0x20008400, 4)

    ok, ret = ps.call(HSM, (6,), limit=300000)
    res = {'mode': mode, 'ok': ok, 'ret': ret, 'read': hit['read'],
           's8a': rd(S8A, 1), 's89': rd(S89, 1), 'phase': rd(PHASE, 1),
           'permit': rd(PERMIT, 1),
           'field': bytes(uc.mem_read(FIELD_BASE, 20)).hex(' ')}

    if res['s89'] == 2:
        ok2, ret2 = ps.call(CLS1_P6, (0, 0), limit=8000)
        res['p6ok'] = ok2
        res['phase'] = rd(PHASE, 1)
        res['iris'] = hit['iris']
        for t in range(300):
            ps.call(0x0802E154, (), limit=300)
            ps.call(0x0802E192, (), limit=300)
            ps.call(0x0802E380, (), limit=300)
        res['up'] = hit['up']
        res['upper_state'] = rd(0x20007E70 + 4, 1)
    return res, ps


def main():
    for mode in ('A', 'B'):
        print('=' * 74)
        print('模式 %s' % mode)
        print('=' * 74)
        res, ps = run(mode)
        print('  HSM: ok=%s ret=%s  设备读调用=%d' % (res['ok'], res['ret'],
                                                  res['read']))
        print('  S8A=%d S89=%d PERMIT(0x20008573)=%d PHASE=%d'
              % (res['s8a'], res['s89'], res['permit'], res['phase']))
        print('  字段区: %s' % res['field'])
        if res['s89'] == 2:
            print('  ★★ 点火: p6ok=%s PHASE=%d iris_start=%d'
                  % (res.get('p6ok'), res['phase'], res.get('iris', 0)))
            print('     300 tick 后：上层分派器=%d 次  上层状态=%d'
                  % (res.get('up', 0), res.get('upper_state', -1)))
        else:
            raw = bytes(ps.uc.mem_read(FIELD_BASE, 20))
            print('  字段区 ascii: |%s|'
                  % ''.join(chr(b) if 32 <= b < 127 else '.' for b in raw))
        print()


if __name__ == '__main__':
    main()
