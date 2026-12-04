#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""t_unlock_drive.py — 受控 PHASE=6 解锁 + 真实光圈命令(type=0x03 handler)驱动 + 扫 mode 找「快」剖面

【路线】计划 B：只伪造 PHASE=6（消融实验 t_ablate.py 已证「只有 PHASE/STATE=6 不可省」）。
  光圈命令走固件自己的 0x0803BED6 handler（真实目标/事件代码），不伪造目标/事件。

【复用已验证基线】本类直接子类化 t_stack_bench.Run，继承其已验证的
  call/step/hook/motor_model/to_safe 驱动循环（该循环产出完整 0→0x1D、到达 tick=287）。
  只参数化命令对象的 mode 字段（obj[0x0E]），并在报告里 dump 模式相关观察点。

【为什么走这条】A 路线（忠实重放 fullinit 握手）被卡：fullinit.txt 在磁盘上不存在，无帧可重放。
  B 路线用最小伪造（仅 PHASE=6 门）即打开上层状态机观测窗口，且命令/目标/事件全程真实。

【观察点】
  mode_cmd [0x20001DDC] = 命令模式（handler 写入 [0x20001DD0+0xC]）
  mode_dd  [0x20006DE4] = 模式位（未验证假设清单 #23: 目标 0/0xFFFF→1 快, 否则 0 慢）
  mode_ctx [0x20002790] = 模式位（proto_spec §7: [0x20002780+0x10]）
  tgt_ctx  [0x200027A0] = 光圈上下文目标
  tgt_cmd  [0x20001DD2] = handler 直接写的目标

用法:
  python t_unlock_drive.py 7          # mode=7 基线
  python t_unlock_drive.py 4          # 扫 mode=4
  python t_unlock_drive.py 0x34       # 扫 mode=0x34
  python t_unlock_drive.py 7 --v5     # 叠加 v5 提速补丁
  python t_unlock_drive.py 7 --new    # 叠加 v5+新门
"""
import struct
import sys

from unicorn.arm_const import UC_ARM_REG_MSP, UC_ARM_REG_PC, UC_ARM_REG_XPSR

import t_stack_bench as TB

# mode 字段写入位置（与 t_stack_bench.Run.run 一致，原硬编码 7）
OBJ_MODE_OFF = 0x0E
HANDLER = 0x0803BED6
FIELD_BASE = 0x20001E80
WAIT_ST = TB.WAIT_ST


class Unlock(TB.Run):
    def __init__(self, target=350, mode=7, realproto=False, max_t=700,
                 use_v5=False, use_new=False):
        super().__init__(use_v5=use_v5, use_new=use_new)
        self.target = target
        self.mode = mode
        self.realproto = realproto
        self.max_t = max_t
        self.arrive_tick = None
        self.seq = []
        self.traj = []
        self.nop = 0

    def fire_command(self):
        """构造字段对象并调固件自己的光圈 handler（与 t_stack_bench 同构，mode 参数化）。
        realproto 模式走 t_e2e 真实协议帧注入；默认走 handler 直调（同一段固件代码）。"""
        self.wr(TB.DEV_STATE, 1)
        if self.realproto:
            from t_e2e import build_f020_body
            body = build_f020_body(self.target, mode=self.mode)
            self.inject(1, list(body))
            return
        obj = bytearray(0x20)
        struct.pack_into('<H', obj, 0x04, 0x1000)
        struct.pack_into('<H', obj, 0x06, 0x1000)
        struct.pack_into('<H', obj, OBJ_MODE_OFF, self.mode & 0xFF)
        self.uc.mem_write(FIELD_BASE, bytes(obj))
        self.call(HANDLER, (FIELD_BASE,))

    def run(self):
        uc = self.uc
        self.hook()
        uc.reg_write(UC_ARM_REG_MSP, struct.unpack('<I', self.sim.fw[0:4])[0])
        uc.reg_write(UC_ARM_REG_PC, 0x08003450)
        uc.reg_write(UC_ARM_REG_XPSR, 0)
        assert self.to_safe(), 'boot 失败'

        if self.use_v5:
            for (off, old, new) in TB.V5_GATES:
                a = 0x08000000 + off
                cur = bytes(uc.mem_read(a + 2, 1))[0]
                assert cur == old, 'v5 门 %08X 期望 %d 实际 %d' % (a, old, cur)
                uc.mem_write(a + 2, bytes([new]))
            for (off, old, new) in TB.V5_SETTLE:
                a = 0x08000000 + off
                cur = bytes(uc.mem_read(a, 1))[0]
                assert cur == old, 'v5 沉淀 %08X 期望 %d 实际 %d' % (a, old, cur)
                uc.mem_write(a, bytes([new]))
        if self.use_new:
            cur = struct.unpack('<H', bytes(uc.mem_read(TB.NEW_GATE_ADDR, 2)))[0]
            assert cur == TB.NEW_GATE_OLD, '新门期望 %04X 实际 %04X' % (
                TB.NEW_GATE_OLD, cur)
            uc.mem_write(TB.NEW_GATE_ADDR, struct.pack('<H', TB.NEW_GATE_NEW))

        self.fire_command()
        self.wr(0x20007874 + 0x14, 1)
        self.wr(0x20007874 + 0x18, 0)
        self.wr(0x20007874 + 0x50, 1)
        self.wr(0x20007874 + 0x10, 10)
        self.wr(0x20008577, 6, 1)
        self.wr(0x200083EC, 0)

        c0 = self.sim.cycles
        last = self.rd(0x20007E70 + 4, 1)
        for t in range(self.max_t):
            self.motor_model()
            self.call(0x0802E154, (), limit=300)
            self.call(0x0802E380, (), limit=300)
            if self.rd(0x200083EC) != 3:
                self.call(0x0803383A + 1, (), limit=800)
            if self.rd(0x20007874 + 0x50, 1) == 0x0B:
                self.wr(0x20007874 + 0x38, 0, 1)
                self.wr(0x20007874 + 0x50, 0)
            if self.rd(0x20007874 + 0x50, 1) != 0:
                self.call(0x0804959A, (), limit=2500)
                c3c = struct.unpack('<i', uc.mem_read(0x20007874 + 0x3C, 4))[0]
                if c3c > 0:
                    self.wr(0x20007874 + 0x3C, c3c - 1)
            if self.rd(0x20008577, 1) != 6:
                self.wr(0x20008577, 6, 1)
            cur = self.rd(0x20007E70 + 4, 1)
            if cur != last:
                self.seq.append(cur)
                last = cur
            if cur in WAIT_ST:
                if self.rd(0x200073DC) == self.rd(0x20008098 + 0x0A, 2):
                    self.wr(0x200073DC + 0x12, 2 if cur == 0x12 else 1, 1)
                    if self.arrive_tick is None:
                        self.arrive_tick = t

        return {
            'mode': self.mode,
            'seq': self.seq,
            'final': self.rd(0x20007E70 + 4, 1),
            'pos': self.rd(0x200073DC),
            'tgt': self.rd(0x20008098 + 0x0A, 2),
            'nop': self.nop,
            'ins': self.sim.cycles - c0,
            'traj': self.traj,
            'arrive': self.arrive_tick,
            'mode_cmd': self.rd(0x20001DDC, 1),
            'mode_dd': self.rd(0x20006DE4, 2),
            'mode_ctx': self.rd(0x20002790, 1),
            'tgt_ctx': self.rd(0x200027A0, 2),
            'tgt_cmd': self.rd(0x20001DD2, 2),
        }


def main():
    mode = int(sys.argv[1], 0) if len(sys.argv) > 1 else 7
    target = int(sys.argv[2]) if len(sys.argv) > 2 else 350
    realproto = '--realproto' in sys.argv
    use_v5 = '--v5' in sys.argv
    use_new = '--new' in sys.argv
    r = Unlock(target=target, mode=mode, realproto=realproto,
               use_v5=use_v5, use_new=use_new).run()
    print('mode=%d target=%d realproto=%s v5=%s new=%s'
          % (mode, target, realproto, use_v5, use_new))
    print('  seq=%s' % ','.join('%X' % s for s in r['seq']))
    print('  final=0x%02X pos=%d tgt=%d nop=%d ins=%d arrive=%s'
          % (r['final'], r['pos'], r['tgt'], r['nop'], r['ins'], r['arrive']))
    print('  mode_cmd[0x20001DDC]=%d mode_dd[0x20006DE4]=%d '
          'mode_ctx[0x20002790]=%d tgt_ctx=%d tgt_cmd=%d'
          % (r['mode_cmd'], r['mode_dd'], r['mode_ctx'], r['tgt_ctx'], r['tgt_cmd']))


if __name__ == '__main__':
    main()
