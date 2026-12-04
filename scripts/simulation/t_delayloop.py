#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""t_delayloop.py — 量化「握手状态机的空转延时」

【关键发现】
  0x08048D52 内有两段嵌套循环：
     for i in range(10):            # [sp+8]
        for j in range(1000):       # [sp+4]
           for k in range(4):       # [sp]
              bl 0x0802E5B0        # ← nop; bx lr  空函数！
  每段 10*1000*4 = 40000 次空转，两段共 80000 次。
  ★ 这是纯软件空转，不是硬件等待 —— 可以缩短。

【本脚本】
  1. 加大 limit 跑完 0x08048D52，实测耗时与是否返回
  2. 统计实际执行的 0x0802E5B0 次数
  3. 报告 PHASE / S89 / S8A 的最终值

用法: python t_delayloop.py [limit]
"""
import struct
import time

from proto_sim import ProtoSim
from unicorn import UC_HOOK_CODE

FW = 'fw_F051_ver03.bin'
HSM = 0x08048D52
NOPCALL = 0x0802E5B0
PHASE = 0x20008577
S89 = 0x20008589
S8A = 0x2000858A
FIELD_BASE = 0x20001E80

LIMIT = int(__import__('sys').argv[1]) if len(__import__('sys').argv) > 1 else 60000


def main():
    ps = ProtoSim(FW)
    assert ps.boot(), 'boot 失败'
    uc = ps.uc
    cnt = {'nop': 0}
    from unicorn.arm_const import UC_ARM_REG_R0

    def on_code(u, addr, size, user):
        if addr == NOPCALL:
            cnt['nop'] += 1

    uc.hook_add(UC_HOOK_CODE, on_code, begin=NOPCALL, end=NOPCALL)

    print('跑 0x08048D52(6)  limit=%d ...' % LIMIT)
    t0 = time.time()
    ok, ret = ps.call(HSM, (6,), limit=LIMIT)
    dt = time.time() - t0
    print('  ok=%s ret=%s  耗时 %.1f s  空转调用次数=%d'
          % (ok, ret, dt, cnt['nop']))
    print('  PHASE=%d  S89=%d  S8A=%d'
          % (ps.rd(PHASE, 1), ps.rd(S89, 1), ps.rd(S8A, 1)))
    raw = bytes(uc.mem_read(FIELD_BASE, 32))
    print('  字段区: %s' % raw.hex(' '))
    print('  |%s|' % ''.join(chr(b) if 32 <= b < 127 else '.' for b in raw))

    # 估算：若 80000 次空转 → 每段 40000
    if cnt['nop']:
        print('\n  实测空转 %d 次 ≈ %d 段 × 40000' % (cnt['nop'],
                                                   cnt['nop'] // 40000))


if __name__ == '__main__':
    main()
