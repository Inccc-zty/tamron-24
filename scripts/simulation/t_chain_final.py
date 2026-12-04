#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""t_chain_final.py — 验证「0x20008589=2 → 类1[+0x08] → PHASE=6」链条最后一段

【已知链条（静态 + 局部实证）】
  vtable[0][+0x2C](cmd=2) → 返回 [0x20008589]      （0x080492A4）
  vtable[1][+0x08] = 0x08033777 前置：该返回值必须 == 2
  通过后 → iris_start(0x08034ED0) → PHASE=6 → 虹膜事件被点燃

【本脚本】
  1. 直接置 0x20008589=2，调 类1[+0x08]，验证 PHASE 是否变 6
  2. 成功后跑真实节拍，看虹膜事件是否被点燃（class2 槽 / iris_evt）
  3. 报告 iris_start 被调用的证据

用法: python t_chain_final.py
"""
from proto_sim import ProtoSim

FW = 'fw_F051_ver03.bin'
PHASE = 0x20008577
S89 = 0x20008589
S8A = 0x2000858A
STATE = 0x20008580
CLS1_P6 = 0x08033777
IRIS_START = 0x08034ED0
IRIS_START2 = 0x08034EDE
CLS2_SLOT = 0x200076F4       # class2 槽表
SETEVENT = 0x0802E32A

SAFE = 0x0802E41C


def main():
    ps = ProtoSim(FW)
    assert ps.boot(), 'boot 失败'
    uc = ps.uc
    from unicorn import UC_HOOK_CODE
    from unicorn.arm_const import UC_ARM_REG_R0

    hit = {'iris': 0, 'p6': 0, 'setevent': 0}

    def on_code(u, addr, size, user):
        if addr in (IRIS_START, IRIS_START2):
            hit['iris'] += 1
        elif addr == CLS1_P6:
            hit['p6'] += 1
        elif addr == SETEVENT:
            hit['setevent'] += 1

    for a in (IRIS_START, IRIS_START2, CLS1_P6, SETEVENT):
        uc.hook_add(UC_HOOK_CODE, on_code, begin=a, end=a)

    print('初始: PHASE=%d S89=%d S8A=%d STATE=%d'
          % (ps.rd(PHASE, 1), ps.rd(S89, 1), ps.rd(S8A, 1), ps.rd(STATE, 1)))

    # 模拟握手完成：0x2000858A=2 → 0x20008589=2
    ps.wr(S8A, 2, 1)
    ps.wr(S89, 2, 1)
    print('置 0x2000858A=2, 0x20008589=2')

    # 先确认 cmd=2 现在返回 2
    ok, ret = ps.call(0x0804926D, (2, 0, 0), limit=2000)
    print('vtable[0][+0x2C](cmd=2) 返回 %d (ok=%s)  ← 需 ==2' % (ret, ok))

    # 调 类1[+0x08]
    ok, ret = ps.call(CLS1_P6, (0, 0), limit=5000)
    print('调 类1[+0x08](0x08033777): ok=%s ret=%s' % (ok, ret))
    print('之后: PHASE=%d  STATE=%d  iris_start命中=%d setevent命中=%d'
          % (ps.rd(PHASE, 1), ps.rd(STATE, 1), hit['iris'], hit['setevent']))

    # dump class2 槽表
    print('\nclass2 槽表 0x200076F4:')
    for i in range(8):
        a = CLS2_SLOT + i * 16
        print('  slot%d: state=%d ... ptr=0x%08X'
              % (i, ps.rd(a, 1), ps.rd(a + 0xC)))

    print('\n0x20001DFC (事件寄存器) = 0x%08X' % ps.rd(0x20001DFC))

    print('\nRESULT phase=%d state=%d iris=%d'
          % (ps.rd(PHASE, 1), ps.rd(STATE, 1), hit['iris']))


if __name__ == '__main__':
    main()
