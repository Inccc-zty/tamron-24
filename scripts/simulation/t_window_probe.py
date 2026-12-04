#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""t_window_probe.py — 行为学「快速窗口」判别实验 B：逐拍 dump 窗口相关量找边界

【目的】用户第一手现象 AC.0/A8/A9：开机/休眠唤醒后 1~4 秒光圈动作又快又准（任意档位），
  之后永久变慢。本探针在**已验证的强制驱动循环**（t_unlock_drive.Unlock，子类化
  t_stack_bench.Run，产出完整 1→0x1D）里逐拍采样下列窗口候选量，找有没有一个状态/拍
  发生"快→慢"翻转：

  - DE0       [0x20001DE0]  快1/慢2 模式位（fn@0x0803C25E 经协议 subtype10 翻转）
  - DE8       [0x20001DE8]  设备就绪/忙字节
  - ONE_SHOT  [0x200083F0]  one-shot 初始化标志（清0→重启2001窗口）
  - WIN_START [0x20007E78]  2001-tick 窗口起点（唯一写点 0x08039FB0）
  - UPPER_ST  [0x20007E74]  上层状态（0xFF=空闲/超时）
  - TICK      [0x200084F8]  固件的 tick
  - FRAME_T   [0x20007EC0]  命令帧类型（==5 走 0x08037EA0 开环路径）

  并 hook 以下关键写入/判断点，记录"事件发生在第几拍"：
  - 0x08039E54  2001 门判断（cmp r0,r1）
  - 0x08039E6C/74 写状态 0xFF（超时关窗）
  - 0x08039FB0  写窗口时间戳
  - 0x0803C286/292 DE0 翻转 1/2
  - 0x0803D37E  subtype 分派 blx

【纪律】★ 本循环是"非忠实墙钟"（靠电机模型推状态机、强制 PHASE=6），
  已证 v5 在此 arrive 恒 287 不变，**不可用于量化提速比**。
  但它是唯一能跑通完整 0→0x1D 上层序列的探针，适合观测"状态/模式位在何时翻转"。
  结论只作【推理】，要升级必须回到 t_enc/t_abc 忠实闭环或真机。

用法: python t_window_probe.py [target] [--v5]
"""
import sys
from unicorn import UC_HOOK_CODE
from unicorn.arm_const import UC_ARM_REG_R0, UC_ARM_REG_R8, UC_ARM_REG_R1

import t_unlock_drive as U
import t_stack_bench as TB

DE0, DE8, ONE_SHOT, WIN_START = 0x20001DE0, 0x20001DE8, 0x200083F0, 0x20007E78
UPPER_ST, TICK, FRAME_T = 0x20007E70 + 4, 0x200084F8, 0x20007EC0
MODEBIT = 0x2000801C + 4
P_B2001, P_FF1, P_FF2, P_WINSTAMP = 0x08039E54, 0x08039E6C, 0x08039E74, 0x08039FB0
P_DE0_1, P_DE0_2, P_SUBTYPE = 0x0803C286, 0x0803C292, 0x0803D37E


class WindowProbe(U.Unlock):
    def __init__(self, *a, **k):
        super().__init__(*a, **k)
        self.samples = []      # (t, de0, de8, oneshot, winstart, upper, tick, framet, modebit)
        self.events = []       # (t, label, extra)
        self._t = -1

    def hook(self):
        super().hook()                       # 保留父类的 NOPCALL/EXEC_RET/TICK 等钩子
        uc = self.uc

        def on_tick(u, addr, size, user):
            # SYSTICK 入口：每拍正好一次，采一次窗口快照
            self._t += 1
            self.samples.append((
                self._t,
                self.rd(DE0, 4), self.rd(DE8, 1), self.rd(ONE_SHOT, 4),
                self.rd(WIN_START, 4), self.rd(UPPER_ST, 1),
                self.rd(TICK, 4), self.rd(FRAME_T, 1), self.rd(MODEBIT, 4),
            ))

        def on_event(u, addr, size, user):
            tag = {
                P_B2001: 'B2001门判断', P_FF1: '写0xFF(超时1)', P_FF2: '写0xFF(超时2)',
                P_WINSTAMP: '写窗口时间戳', P_DE0_1: 'DE0=1(快)', P_DE0_2: 'DE0=2(慢)',
                P_SUBTYPE: 'subtype分派',
            }.get(addr, '?')
            extra = ''
            if addr == P_B2001:
                extra = 'r8=%d win=%d diff=%d' % (
                    u.reg_read(UC_ARM_REG_R8), self.rd(WIN_START, 4),
                    (u.reg_read(UC_ARM_REG_R8) - self.rd(WIN_START, 4)) & 0xFFFFFFFF)
            elif addr == P_SUBTYPE:
                extra = 'subtype=%d' % self.rd(0x20001DD0 + 5, 1)
            self.events.append((self._t, tag, extra))

        uc.hook_add(UC_HOOK_CODE, on_tick, begin=TB.SYSTICK, end=TB.SYSTICK)
        for a in (P_B2001, P_FF1, P_FF2, P_WINSTAMP, P_DE0_1, P_DE0_2, P_SUBTYPE):
            uc.hook_add(UC_HOOK_CODE, on_event, begin=a, end=a)

    def report(self, r):
        print('  seq=%s final=0x%02X pos=%d tgt=%d arrive=%s'
              % (','.join('%X' % s for s in r['seq']), r['final'], r['pos'],
                 r['tgt'], r['arrive']))
        print('\n--- 窗口相关事件（第几拍 / 事件 / 附加）---')
        for t, tag, extra in self.events[:60]:
            print('  t=%-4s %-16s %s' % (t, tag, extra))
        if len(self.events) > 60:
            print('  ... 共 %d 条' % len(self.events))

        print('\n--- 逐拍快照（t | DE0 DE8 ONE_SHOT WIN_START UPPER TICK FRAME MODEBIT）---')
        print('  只打印"发生变化的拍"，首拍与末拍必打印')
        prev = None
        for i, s in enumerate(self.samples):
            if i == 0 or i == len(self.samples) - 1 or (prev is not None and s[1:] != prev[1:]):
                print('  t=%-4d DE0=%d DE8=%d ONE=%d WIN=%d UPPER=%02X TICK=%d FRAME=%d MODE=%d'
                      % (s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7], s[8]))
            prev = s

        print('\n--- 翻转点判定 ---')
        for idx, field, name in ((1, 'DE0', '快1→慢2'), (3, 'ONE_SHOT', 'one-shot'),
                                 (5, 'UPPER', '上层状态'), (7, 'FRAME', '帧类型'),
                                 (8, 'MODE', '模式位')):
            flips = [(self.samples[i][0], self.samples[i - 1][idx], self.samples[i][idx])
                     for i in range(1, len(self.samples))
                     if self.samples[i][idx] != self.samples[i - 1][idx]]
            print('  %-9s 变化 %d 次: %s' % (name, len(flips), flips[:8]))


def main():
    target = int(sys.argv[1]) if len(sys.argv) > 1 and not sys.argv[1].startswith('--') else 350
    use_v5 = '--v5' in sys.argv
    print('=== 窗口探针 target=%d v5=%s ===' % (target, use_v5))
    p = WindowProbe(target=target, mode=7, use_v5=use_v5, max_t=220)
    r = p.run()
    p.report(r)


if __name__ == '__main__':
    main()
