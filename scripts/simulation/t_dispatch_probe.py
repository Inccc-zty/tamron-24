#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""t_dispatch_probe.py — 运行时 hook 事件分发器的 blx，捕获 event 2 的真实处理器

hook 点：
  0x0802E03E  (第一函数 blx r2，offset 0x28 路径)
  0x0802E072  (第二函数 blx r3，offset 0x2c 路径)
调用 0x0802E01A(2, 0x18, 0) 后看 r2/r3 落点。
"""
from unicorn import *
from unicorn.arm_const import *
from proto_sim import ProtoSim

HOOK1 = 0x0802E03E
HOOK2 = 0x0802E072


def main():
    ps = ProtoSim(verbose=False)
    ps.boot()
    uc = ps.uc
    caught = {}

    def on_code(u, addr, size, user):
        if addr == HOOK1:
            caught['h1'] = u.reg_read(UC_ARM_REG_R2)
        elif addr == HOOK2:
            caught['h2'] = u.reg_read(UC_ARM_REG_R3)

    h = uc.hook_add(UC_HOOK_CODE, on_code, begin=HOOK1, end=HOOK2)

    # 直接调事件分发器 event=2, subtype=0x18, flag=0
    ok, ret = ps.call(0x0802E01A, (2, 0x18, 0), limit=4000)
    uc.hook_del(h)
    print('call ok=%s ret=0x%08X' % (ok, ret & 0xFFFFFFFF if ret >= 0 else ret))
    print('hook1 (blx r2) 目标 =', '0x%08X' % caught['h1'] if 'h1' in caught else '未命中')
    print('hook2 (blx r3) 目标 =', '0x%08X' % caught['h2'] if 'h2' in caught else '未命中')

    # 反汇编命中的处理器，找 [0x20008580] cmp #6
    for k in ('h1', 'h2'):
        if k in caught:
            tgt = caught[k] & ~1
            print('\n--- %s 处理器 0x%08X ---' % (k, tgt))
            import struct
            from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB, CS_MODE_MCLASS
            fw = open('fw_F051_ver03.bin', 'rb').read()
            md = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS)
            md.skipdata = True
            gate = False
            for i in md.disasm(fw[tgt - 0x08000000: tgt - 0x08000000 + 2400], tgt):
                if i.mnemonic == 'bx' and 'lr' in i.op_str:
                    break
                if i.mnemonic.startswith('ldr') and '[pc' in i.op_str:
                    try:
                        imm = int(i.op_str.split('#')[1].split(']')[0], 0)
                    except Exception:
                        imm = 0
                    la = ((i.address + 4) & ~3) + imm
                    if la == 0x20008580:
                        gate = True
                        print('  %08X  %s %s   <<< 读系统状态' % (i.address, i.mnemonic, i.op_str))
            print('  读 [0x20008580] ?', gate)


if __name__ == '__main__':
    main()
