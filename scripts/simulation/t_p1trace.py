#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""t_p1trace.py — 打破「命令字段无人读」的鸡生蛋（P1 攻坚）

【背景】
  cmd 0x0C 能真实写入 0x20002AB4（协议层已 7/7 验证），但实测该字段
  在 boot / 主循环 / class10-12 里**读 0 次** —— 因为消费它的上层光圈流水线没转。

【本实验】
  并行做两件事：
    1. 用协议帧把 0x20002AB4 写成可识别值 0x340C（DEV状态=2 时才能进 handler）
    2. 用 PHASE=6 伪造把上层 29 态流水线转起来（t_ignite9 的节拍）
  同时挂 READS 钩子蹲守 0x20002AB4 / 0x20002AB8 / 0x20002792 / 0x200027A0，
  抓到读取的 PC —— 那就是「命令字段 → 光圈目标」这条链的入口。

用法: python t_p1trace.py [fw.bin] [max_tick]
"""
import struct
import sys

from unicorn import *
from unicorn.arm_const import *

from proto_sim import ProtoSim

FW = sys.argv[1] if len(sys.argv) > 1 else 'fw_F051_ver03.bin'
MAXT = int(sys.argv[2]) if len(sys.argv) > 2 else 400

SAFE = 0x0802E41C
UPPER, PHASE, SM3, TICK = 0x20007E70, 0x20008577, 0x200083EC, 0x200084F8
ST, POS, LENS, CMD = 0x20007874, 0x200073DC, 0x20007A14, 0x20008098
DEV_STATE = 0x20001DE0

SYSTICK, DISP2, SM3FN, CMDSM = 0x0802E154, 0x0802E380, 0x0803383A, 0x0804959A

# 监视目标
WATCH = {
    'cmd字段A 0x20002AB4': (0x20002AB4, 0x20002AB7),
    'cmd字段B 0x20002AB8': (0x20002AB8, 0x20002ABB),
    '快模式目标 0x20002792': (0x20002792, 0x20002793),
    '光圈目标 0x200027A0': (0x200027A0, 0x200027A3),
    'LENS[+0x1C] 0x20007A30': (0x20007A30, 0x20007A33),
}


def main():
    ps = ProtoSim(FW)
    assert ps.boot(), 'boot 失败'
    uc = ps.uc
    rd, wr = ps.rd, ps.wr

    # ---------- 步骤 1：协议帧写命令字段（此时 DEV状态=2，handler 才放行） ----------
    print('=' * 72)
    print('步骤1 协议注入 cmd 0x0C（载荷 0x34）')
    out = ps.inject(1, [0x0C, 0x34])
    val = rd(0x20002AB4, 2)
    print('  0x20002AB4 = 0x%04X  (期望 0x340C)  槽 err=%d'
          % (val, out['slot_after']['err']))
    print('  DEV状态=[0x20001DE0]=%d  EPORT=[0x20001DE8]=%d'
          % (rd(DEV_STATE), rd(0x20001DE8, 1)))

    # ---------- 步骤 2：切到流水线模式（t_ignite9 的伪造） ----------
    print()
    print('步骤2 切流水线模式（PHASE=6 伪造）')
    wr(DEV_STATE, 1)
    obj = bytearray(0x20)
    struct.pack_into('<H', obj, 0x04, 0x1000)
    struct.pack_into('<H', obj, 0x06, 0x1000)
    struct.pack_into('<H', obj, 0x0E, 7)
    uc.mem_write(0x20001E80, bytes(obj))
    ps.call(0x0803BED6, [0x20001E80])
    wr(ST + 0x14, 1)
    wr(ST + 0x18, 0)
    wr(ST + 0x50, 1)
    wr(ST + 0x10, 10)
    wr(PHASE, 6, 1)
    wr(SM3, 0)
    print('  已设 PHASE=6 / 电机状态机 state=1')

    # ---------- 步骤 3：挂读钩子 ----------
    reads = {k: [] for k in WATCH}

    for name, (lo, hi) in WATCH.items():
        def mk(nm):
            def cb(u, access, addr, size, value, user):
                if len(reads[nm]) < 30:
                    reads[nm].append((u.reg_read(UC_ARM_REG_PC), addr, value))
            return cb
        uc.hook_add(UC_HOOK_MEM_READ, mk(name), begin=lo, end=hi)

    # 也统计上层/class12 调用
    hits = {}
    def on_code(u, addr, size, user):
        hits[addr] = hits.get(addr, 0) + 1
    for a in (0x08039E02, 0x08039F0A, 0x0803D4D2, 0x0803C25E):
        uc.hook_add(UC_HOOK_CODE, on_code, begin=a, end=a)

    # ---------- 步骤 4：跑流水线 ----------
    print()
    print('步骤3 跑流水线 %d tick' % MAXT)
    last = rd(UPPER + 4, 1)
    seq = []
    for t in range(MAXT):
        ps.call(SYSTICK, (), limit=300)
        ps.call(DISP2, (), limit=300)
        if rd(SM3) != 3:
            ps.call(SM3FN + 1, (), limit=800)
        if rd(ST + 0x50, 1) == 0x0B:
            wr(ST + 0x38, 0, 1)
            wr(ST + 0x50, 0)
        if rd(ST + 0x50, 1) != 0:
            ps.call(CMDSM, (), limit=2500)
            c3c = struct.unpack('<i', uc.mem_read(ST + 0x3C, 4))[0]
            if c3c > 0:
                wr(ST + 0x3C, c3c - 1)
        if rd(PHASE, 1) != 6:
            wr(PHASE, 6, 1)
        cur = rd(UPPER + 4, 1)
        if cur != last:
            seq.append(cur)
            print('  t=%-4d 上层 0x%02X -> 0x%02X' % (t, last, cur))
            last = cur
        if cur == 0x1D or cur == 0xFF:
            break

    # ---------- 结果 ----------
    print()
    print('=' * 72)
    print('最终上层状态 = 0x%02X   序列长度 %d' % (rd(UPPER + 4, 1), len(seq)))
    print('调用计数: 0x08039E02=%d  0x08039F0A=%d  class12=%d  解析器0x0803C25E=%d'
          % (hits.get(0x08039E02, 0), hits.get(0x08039F0A, 0),
             hits.get(0x0803D4D2, 0), hits.get(0x0803C25E, 0)))
    print()
    print('=== 字段读取记录 ===')
    any_read = False
    for name, lst in reads.items():
        print('  %-22s 读 %d 次' % (name, len(lst)))
        for pc, a, v in lst[:6]:
            print('      PC=%08X 读 %08X = 0x%X' % (pc, a, v & 0xFFFFFFFF))
            any_read = True
    print()
    print('RESULT reads=%d final=%d'
          % (sum(len(v) for v in reads.values()), rd(UPPER + 4, 1)))


if __name__ == '__main__':
    main()
