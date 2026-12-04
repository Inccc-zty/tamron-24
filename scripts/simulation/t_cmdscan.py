#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""t_cmdscan.py — 命令字 → RAM 写入目标 全量扫描

【方法】
  对每个命令字 cmd（0x0B..0x25），在**全新 boot** 后注入一帧 `[cmd, 0x34, 0x12, 0x56, 0x78]`，
  用 MEM_WRITE 钩子记录所有 RAM 写（PC, 地址, 宽度, 值），最后对比出「每个 cmd 写哪些地址」。
  这样一次拿到 命令字 → 字段地址 的完整映射表。

【已知】
  cmd 0x0A = 字段布局（消耗 17 字节，重建字段表）
  cmd 0x0B = 回显（memcpy 到 0x200084CC）
  cmd 0x0C = 写 16 位字段到 0xEE000C34 -> 0x20002AB4

用法: python t_cmdscan.py [fw.bin] [cmd列表,逗号分隔]
"""
import struct
import sys

from unicorn import *
from unicorn.arm_const import *

import proto_sim
from proto_sim import (ProtoSim, BUF, SLOT_BASE, FIELD_TBL)

FW = sys.argv[1] if len(sys.argv) > 1 else 'fw_F051_ver03.bin'
CMDS = ([int(x, 0) for x in sys.argv[2].split(',')] if len(sys.argv) > 2
        else list(range(0x0B, 0x26)))

RAM_LO, RAM_HI = 0x20000000, 0x20010000
# 过滤：接收/发送缓冲区 + 调用栈区（每次 call 有大量 push/pop，会把记录灌满）
BUF_LO, BUF_HI = 0x20007000, 0x20007200
STK_LO, STK_HI = 0x20001000, 0x20002000


def scan_one(cmd, payload_tail=(0x34, 0x12, 0x56, 0x78)):
    ps = ProtoSim(FW)
    if not ps.boot():
        return None
    uc = ps.uc
    writes = []

    def on_write(u, access, addr, size, value, user):
        if not (RAM_LO <= addr < RAM_HI):
            return
        if BUF_LO <= addr < BUF_HI or STK_LO <= addr < STK_HI:
            return
        if len(writes) < 2000:
            writes.append((u.reg_read(UC_ARM_REG_PC), addr, size, value))

    payload = [cmd] + list(payload_tail)
    h = uc.hook_add(UC_HOOK_MEM_WRITE, on_write, begin=RAM_LO, end=RAM_HI - 1)
    out = ps.inject(1, payload)
    uc.hook_del(h)

    slot = SLOT_BASE + 16
    return {
        'state': out['slot_after']['state'],
        'err': out['slot_after']['err'],
        'writes': writes,
        'tgt': ps.rd(0x200027A0, 2),
        'mode': ps.rd(0x20006DD4 + 0x10, 2),
        'phase': ps.rd(0x20008577, 1),
    }


def main():
    P = print
    P('=' * 78)
    P('命令字 → RAM 写入 扫描   fw=%s' % FW)
    P('=' * 78)
    P('%-6s %-5s %-4s %-28s %s' % ('cmd', 'state', 'err', '写入的 RAM 地址(去重)', '备注'))
    P('-' * 78)

    result = {}
    for cmd in CMDS:
        r = scan_one(cmd)
        if r is None:
            P('0x%02X   boot 失败' % cmd)
            continue
        result[cmd] = r
        # 去重（保留首次写入的地址和值）
        seen = {}
        for pc, addr, size, val in r['writes']:
            if addr not in seen:
                seen[addr] = (pc, size, val)
        keys = sorted(seen)
        note = ''
        if r['tgt'] != 0:
            note += '★光圈目标=%d ' % r['tgt']
        if r['mode'] != 0:
            note += 'mode=%d ' % r['mode']
        if r['phase'] != 4:
            note += 'PHASE=%d ' % r['phase']
        P('0x%02X   %-5d %-4d %-28s %s'
          % (cmd, r['state'], r['err'],
             ','.join('%08X' % a for a in keys[:6]) + (' ...' if len(keys) > 6 else ''),
             note))
        for a in keys[:8]:
            pc, size, val = seen[a]
            P('        -> %08X  (PC=%08X size=%d val=0x%X)' % (a, pc, size, val & 0xFFFF))

    P()
    P('=' * 78)
    P('★ 重点：写了 0x200027A0（光圈目标）或 0x20002780 区的命令')
    hit = []
    for cmd, r in result.items():
        addrs = {a for _, a, _, _ in r['writes']}
        near = [a for a in addrs if 0x20002780 <= a < 0x20002800]
        if near:
            hit.append((cmd, near))
            P('  cmd 0x%02X -> %s' % (cmd, ', '.join('%08X' % a for a in sorted(near))))
    if not hit:
        P('  （本轮扫描未命中——目标字段可能由更长的字段布局命令 + 特定子命令组合写入）')
    P('=' * 78)


if __name__ == '__main__':
    main()
