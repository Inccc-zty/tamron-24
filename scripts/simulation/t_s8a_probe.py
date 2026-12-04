#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""t_s8a_probe.py — 定位 S8A(0x2000858A)=2 的设置者

链式前提（来自点火链记录）：
  S8A=2 →(0x08048FB8)→ S89=2 → vtable[0][+0x2C](cmd=2) 返回 2
        → 类1[+0x08]=0x08033777 前置满足 → iris_start → PHASE=6

本探针：
  1. boot
  2. 预写厂商串到 field[2] (0x20001E80 + 2*32)
  3. 读 vtable[0] = [0x20001C4C]；fn = [vtable[0] + 0x2C]
  4. 挂写钩捕捉 0x2000858A 的写入
  5. call fn(cmd=2)，看是否把 S8A 置 2
"""
import struct
from unicorn import UC_HOOK_MEM_WRITE
import proto_sim as P

FW = 'fw_F051_ver03.bin'
S8A = 0x2000858A
S89 = 0x20008589
FIELD_BASE = 0x20001E80
VENDOR = b'MRON Co.,Ltd. '   # 14B, ROM 0x0804DF20


def main():
    ps = P.ProtoSim(FW)
    assert ps.boot(), 'boot 失败'
    print('boot OK')
    uc = ps.uc
    rd = ps.rd

    # 预写厂商串
    uc.mem_write(FIELD_BASE + 2 * 32, VENDOR)
    print('field[2] 已写厂商串')

    # 读 vtable[0][+0x2C]
    cls_tab = rd(0x20001C4C)
    vt0 = rd(cls_tab)                  # vtable[0] 基址
    fn = rd(vt0 + 0x2C)
    print('类派发表@0x20001C4C = 0x%08X  vtable[0]=0x%08X  [+0x2C]=0x%08X'
          % (cls_tab, vt0, fn))

    # 写钩捕捉 S8A
    writes = []

    def on_write(u, access, address, size, value, user):
        if address == S8A:
            writes.append((u.reg_read(P.UC_ARM_REG_PC), value, size))

    uc.hook_add(UC_HOOK_MEM_WRITE, on_write, begin=S8A, end=S8A + 1)

    print('S8A 改前 = %d  S89 = %d' % (rd(S8A, 1), rd(S89, 1)))
    ok, ret = ps.call(fn, (2,), limit=4000)
    print('call vtable[0][+0x2C](cmd=2): ok=%s ret=%s' % (ok, ret))
    print('S8A 改后 = %d  S89 = %d' % (rd(S8A, 1), rd(S89, 1)))
    print('--- 0x2000858A 的写入事件 (%d) ---' % len(writes))
    for pc, v, sz in writes:
        print('  PC=0x%08X 写值=%d size=%d' % (pc, v, sz))


if __name__ == '__main__':
    main()
