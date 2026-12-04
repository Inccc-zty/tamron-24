#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""t_fastboot.py — ★★ 决定性实验：缩短握手状态机的空转延时

【背景（本轮已实证）】
  0x08048D52（握手状态机）内含两段嵌套循环：
     for i in range(10):            # [sp+8]
        for j in range(1000):       # [sp+4]
           for k in range(4):       # [sp]
              bl 0x0802E5B0        # ← nop; bx lr  ← 纯空转！
  0x0802E5B0 = nop; bx lr（空函数）
  实测：一次调用 = 4000 万条指令 / 164 万次空转 ≈ 296 ms @72MHz
  ★ 这是「开机慢」的纯软件忙等，不是硬件等待。

【改造方案（全部改 16-bit 分支，不改变指令宽度）】
  Thumb-2 16-bit B<cond>:  1101 cond offset8      (target = PC+4 + off8*2)
  Thumb-2 16-bit B:        11100 offset11         (target = PC+4 + off11*2)
  → 把 bhs(cond=0xD) 换成无条件 b，只需把高 5 位从 1101 改 11100，
    并把 8-bit 偏移扩成 11-bit（此处分支距离都很近，放得下）。

  变体 V1「跳中层」：0x08048D8C / 0x08048DD6 的 bhs → b
      → 每段只跑外层 10 次，延时几乎归零
  变体 V2「跳外层」：0x08048D80 / 0x08048DCA 的 bhs → b
      → 整段延时完全跳过
  变体 V3「跳内层」：0x08048D96 / 0x08048DE0 的 bhs → b
      → 每段 10×1000 次廉价迭代

【判定标准】
  握手状态机跑完后：0x2000858A → 2 → 0x20008589 → 2
  → 调 类1[+0x08](0x08033777) → PHASE=6 + iris_start 被调用
  若 V1/V2/V3 任一能让 PHASE=6 成立 ⇒ 「握手延时是可砍的软件空转」。

【重要】只改仿真器内存，不落盘、不改固件文件；不涉及任何硬件写入/擦除。

用法: python t_fastboot.py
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
CLS1_P6 = 0x08033777
CLS0_CMD = 0x0804926D
FIELD_BASE = 0x20001E80
IRIS_START = 0x08034ED0

# ---- 16-bit 分支改写表 ----
# (地址, 原条件分支目标)  → 改成无条件 b
BRANCHES = {
    'V1_跳中层': [(0x08048D8C, 0x08048DAC), (0x08048DD6, 0x08048DF6)],
    'V2_跳外层': [(0x08048D80, 0x08048DB4), (0x08048DCA, 0x08048DFE)],
    'V3_跳内层': [(0x08048D96, 0x08048DA4), (0x08048DE0, 0x08048DEE)],
}


def make_uncond_b(addr, target):
    """把 addr 处的 16-bit 条件分支改成无条件 b，返回新的半字"""
    off = target - (addr + 4)
    assert off % 2 == 0 and 0 <= off // 2 < 0x800, (addr, target, off)
    hw = 0xE000 | (off // 2)
    return hw


def run_variant(name, patches, limit=40000):
    ps = ProtoSim(FW)
    assert ps.boot(), 'boot 失败'
    uc = ps.uc
    cnt = {'nop': 0, 'iris': 0}

    def on_code(u, addr, size, user):
        if addr == NOPCALL:
            cnt['nop'] += 1
        elif addr == IRIS_START:
            cnt['iris'] += 1

    uc.hook_add(UC_HOOK_CODE, on_code, begin=NOPCALL, end=NOPCALL)
    uc.hook_add(UC_HOOK_CODE, on_code, begin=IRIS_START, end=IRIS_START)

    for (a, tgt) in patches:
        old = struct.unpack('<H', bytes(uc.mem_read(a, 2)))[0]
        new = make_uncond_b(a, tgt)
        uc.mem_write(a, struct.pack('<H', new))
        print('    0x%08X: 0x%04X → 0x%04X  (目标 0x%08X)'
              % (a, old, new, tgt))

    c0 = ps.sim.cycles
    t0 = time.time()
    ok, ret = ps.call(HSM, (6,), limit=limit)
    dt = time.time() - t0
    ins = ps.sim.cycles - c0
    s89 = ps.rd(S89, 1)
    s8a = ps.rd(S8A, 1)

    res = {'name': name, 'ok': ok, 'ret': ret, 'ins': ins, 'nop': cnt['nop'],
           'dt': dt, 's89': s89, 's8a': s8a}

    if s89 == 2:
        ok2, ret2 = ps.call(CLS1_P6, (0, 0), limit=8000)
        res['p6'] = ps.rd(PHASE, 1)
        res['iris'] = cnt['iris']
        res['p6ok'] = ok2
    return res, ps


def main():
    print('=' * 78)
    print('A) 基线：不打补丁（limit 足够大）')
    print('=' * 78)
    res, _ = run_variant('baseline', [], limit=40000)
    print('  ok=%s ret=%s 指令=%d 空转=%d 耗时=%.1fs  S89=%d S8A=%d'
          % (res['ok'], res['ret'], res['ins'], res['nop'], res['dt'],
             res['s89'], res['s8a']))
    base_ins = res['ins']

    for name, patches in BRANCHES.items():
        print('\n' + '=' * 78)
        print('B) %s' % name)
        print('=' * 78)
        res, ps = run_variant(name, patches, limit=40000)
        print('  ok=%s ret=%s 指令=%d 空转=%d 耗时=%.2fs  S89=%d S8A=%d'
              % (res['ok'], res['ret'], res['ins'], res['nop'], res['dt'],
                 res['s89'], res['s8a']))
        if res['s89'] == 2:
            print('  ★ S89==2 → 类1[+0x08] ok=%s  PHASE=%d  iris_start=%d'
                  % (res.get('p6ok'), res.get('p6'), res.get('iris', 0)))
        else:
            raw = bytes(ps.uc.mem_read(FIELD_BASE, 32))
            print('  字段区: %s |%s|'
                  % (raw.hex(' '),
                     ''.join(chr(b) if 32 <= b < 127 else '.' for b in raw)))
        if base_ins:
            print('  指令数相比基线: %.2f%%  (省了 %d 条)'
                  % (res['ins'] * 100.0 / base_ins, base_ins - res['ins']))


if __name__ == '__main__':
    main()
