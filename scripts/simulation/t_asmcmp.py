#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""t_asmcmp.py — 求解 `cmp.w r0,#imm` 的 Thumb-2 机器码（用 capstone 反推）

【问题】
  0x08034278 的字节 = b0 f5 96 7f，capstone 解为 `cmp.w r0, #0x12c`。
  但按 ARM ARM T3/T2 编码公式解出的 imm12 = 0x796，对不上。
  ⇒ 需要搞清 capstone 用的到底是哪个编码变体。

【方法】
  1. 系统扫描：固定 Rd=r0，遍历 imm3(0..7) × imm8(0..255)，
     用 capstone 反解出 (mnemonic, op_str)
  2. 找出哪个组合给出 `cmp.w r0, #0x12c`
  3. 归纳出「立即数字段在哪个位」，得到通用的改写公式
  4. 用公式构造新值，再 capstone 验证

用法: python t_asmcmp.py
"""
import struct
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB, CS_MODE_MCLASS

FW = 'fw_F051_ver03.bin'
TARGET_IMM = 0x12C
ADDR = 0x08034278

md = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS)


def disasm1(hw1, hw2):
    b = struct.pack('<HH', hw1, hw2)
    for i in md.disasm(b, ADDR):
        return i.mnemonic, i.op_str
    return None, None


def main():
    fw = open(FW, 'rb').read()
    raw = fw[ADDR - 0x08000000:ADDR - 0x08000000 + 4]
    hw1, hw2 = struct.unpack('<HH', raw)
    print('原指令 @0x%08X: %s  hw1=0x%04X hw2=0x%04X'
          % (ADDR, raw.hex(' '), hw1, hw2))
    print('  capstone: %s %s' % disasm1(hw1, hw2))

    print('\n=== 扫描：找所有能解成 cmp.w r0,#0x12c 的 (hw1,hw2) ===')
    found = []
    for h1 in range(0xF000, 0x10000):
        for h2 in range(0x0000, 0x10000):
            m, o = disasm1(h1, h2)
            if m == 'cmp.w' and o == 'r0, #0x12c':
                found.append((h1, h2))
    print('  找到 %d 组' % len(found))
    for (h1, h2) in found[:10]:
        print('    hw1=0x%04X hw2=0x%04X  bytes=%s'
              % (h1, h2, struct.pack('<HH', h1, h2).hex(' ')))

    if not found:
        print('\n  改用「imm8 + 固定 hw1/hw2」方式扫描 imm3')
        # 固定 hw1/hw2 的其他位，只变 imm3 和 imm8
        for h2 in range(0x0000, 0x10000):
            m, o = disasm1(hw1, h2)
            if m == 'cmp.w' and o == 'r0, #0x12c':
                print('    hw1=0x%04X 改 hw2=0x%04X' % (hw1, h2))
                found.append((hw1, h2))
        print('  找到 %d 组' % len(found))

    if not found:
        print('\n  === 反向：扫描哪些 imm 值能解成 cmp.w r0,#X，并记录 hw2 ===')
        samples = {}
        for h2 in range(0x0000, 0x10000):
            m, o = disasm1(hw1, h2)
            if m == 'cmp.w' and o.startswith('r0, #'):
                v = int(o.split('#')[1].rstrip(')'), 0)
                samples.setdefault(v, []).append(h2)
        print('  可解出的立即数个数: %d' % len(samples))
        for v in sorted(samples)[:20]:
            print('    #0x%X  ->  hw2=0x%04X (共%d个)' % (v, samples[v][0],
                                                   len(samples[v])))
        # 找规律
        print('\n  === 规律分析（imm12 -> hw2）===')
        for v in sorted(samples):
            if v in (0x12C, 0x3E8, 0x190, 4, 1, 2):
                h = samples[v][0]
                print('    imm12=0x%03X  hw2=0x%04X  imm3=%d imm8=0x%02X  '
                      '(imm3<<8|imm8)=0x%03X'
                      % (v, h, (h >> 12) & 0x7, h & 0xFF,
                         ((h >> 12) & 0x7) << 8 | (h & 0xFF)))


if __name__ == '__main__':
    main()
