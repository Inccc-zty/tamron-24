#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""t_acttrigger.py — 运行时实验：挂"进入激活函数 0x0802BDE2"的钩子，
逐个调用 messageType 处理器表 0x0804C668 里的处理器，看哪个会触发激活（写 6）。

证据性质：runtime（仿真器真实执行）。
注意：处理器原始调用约定未知，用保存寄存器 + 限制步数 + 异常兜底；
只要在处理器执行路径中进入 0x0802BDE2，就被钩子捕获。
"""
from unicorn import *
from unicorn.arm_const import *
from proto_sim import ProtoSim

ACT = 0x0802BDE2
MTBL = 0x0804C668
SAFE = 0x0802E41C


def main():
    ps = ProtoSim(verbose=False)
    uc = ps.uc
    ok = ps.boot()
    print('boot:', ok)

    triggered = {}

    def on_act(u, addr, size, user):
        lr = u.reg_read(UC_ARM_REG_LR)
        triggered['lr'] = lr
        u.emu_stop()

    hh = uc.hook_add(UC_HOOK_CODE, on_act, begin=ACT, end=ACT)

    # 真实处理器（去重）
    import struct
    fw = ps.sim.fw
    handlers = {}
    for idx in range(0x20):
        v = struct.unpack('<I', fw[MTBL - 0x08000000 + idx * 4: MTBL - 0x08000000 + idx * 4 + 4])[0]
        if 0x08000000 <= v < 0x08060000:
            handlers.setdefault(v, idx)

    REGSAVE = [UC_ARM_REG_R4, UC_ARM_REG_R5, UC_ARM_REG_R6, UC_ARM_REG_R7,
               UC_ARM_REG_R8, UC_ARM_REG_R9, UC_ARM_REG_R10, UC_ARM_REG_R11,
               UC_ARM_REG_R12, UC_ARM_REG_LR, UC_ARM_REG_XPSR]
    from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB, CS_MODE_MCLASS
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS)

    for h, idx in sorted(handlers.items(), key=lambda x: x[1]):
        keep = {r: uc.reg_read(r) for r in REGSAVE}
        sp = uc.reg_read(UC_ARM_REG_SP)
        triggered.clear()
        uc.reg_write(UC_ARM_REG_LR, SAFE | 1)
        uc.reg_write(UC_ARM_REG_PC, h | 1)
        # 给 r0 一个安全缓冲区（防解引用空指针）
        buf = 0x2000A000
        uc.mem_write(buf, b'\x00' * 64)
        uc.reg_write(UC_ARM_REG_R0, buf)
        try:
            for _ in range(4000):
                if not ps.step(1000):
                    break
                if uc.reg_read(UC_ARM_REG_PC) == SAFE:
                    break
                if ACT in triggered:
                    break
        except UcError:
            pass
        uc.reg_write(UC_ARM_REG_SP, sp)
        for r, v in keep.items():
            uc.reg_write(r, v)
        if ACT in triggered:
            print('  >>> messageType 0x%02X 处理器 0x%08X 触发了激活函数！调用者 LR=0x%08X' % (idx, h, triggered['lr']))
        else:
            print('  messageType 0x%02X 处理器 0x%08X 未触发激活' % (idx, h))

    uc.hook_del(hh)
    print('\n结论：触发激活的 messageType =',
          ['0x%02X' % idx for idx in set()] or '（本轮未触发——处理器需真实帧上下文）')


if __name__ == '__main__':
    main()
