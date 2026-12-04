#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""t_hsm_caller.py — 查 0x08048D52 握手状态机为何被反复调用 41 次

方法：hook 0x08048D52 记录 LR（调用者返回地址）与进入次数；
     同时 hook 0x080492DA（唯一静态调用者）验证。
"""
import struct
from collections import Counter

from proto_sim import ProtoSim
from unicorn import UC_HOOK_CODE
from unicorn.arm_const import UC_ARM_REG_R0, UC_ARM_REG_LR

FW = 'fw_F051_ver03.bin'
HSM = 0x08048D52
DISP_CASE6 = 0x080492DA
NOPCALL = 0x0802E5B0
SAFE = 0x0802E41C


def main():
    ps = ProtoSim(FW)
    assert ps.boot(), 'boot 失败'
    uc = ps.uc
    lrs = Counter()
    calls = {'hsm': 0, 'case6': 0, 'nop': 0}
    first_lrs = []

    def on_code(u, addr, size, user):
        if addr == HSM:
            calls['hsm'] += 1
            lr = u.reg_read(UC_ARM_REG_LR) & ~1
            lrs[lr] += 1
            if len(first_lrs) < 5:
                first_lrs.append((calls['hsm'], lr, u.reg_read(UC_ARM_REG_R0)))
        elif addr == DISP_CASE6:
            calls['case6'] += 1
        elif addr == NOPCALL:
            calls['nop'] += 1

    for a in (HSM, DISP_CASE6, NOPCALL):
        uc.hook_add(UC_HOOK_CODE, on_code, begin=a, end=a)

    ok, ret = ps.call(HSM, (6,), limit=40000)
    print('ok=%s ret=%s' % (ok, ret))
    print('HSM 进入次数=%d  case6 调用次数=%d  空转次数=%d'
          % (calls['hsm'], calls['case6'], calls['nop']))
    print('\nHSM 的调用者 (LR) 分布:')
    for lr, n in lrs.most_common():
        print('  LR=0x%08X  ×%d' % (lr, n))
    print('\n前 5 次进入:')
    for (i, lr, r0) in first_lrs:
        print('  #%d  LR=0x%08X  r0=%d' % (i, lr, r0))

    # 反汇编第一个 LR 附近
    if lrs:
        lr = lrs.most_common(1)[0][0]
        print('\n--- 调用者上下文 @0x%08X ---' % lr)
        import subprocess
        import sys
        subprocess.run([sys.executable, 'pyldis.py', '%08X' % (lr - 24), '16'],
                       cwd='.')


if __name__ == '__main__':
    main()
