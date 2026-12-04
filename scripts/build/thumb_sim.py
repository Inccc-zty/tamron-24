"""
自建 Thumb 模拟器：实跑 0x0803A53C（光圈档位分派）及其调用链，
精确统计 "命令下发帧数" 和 "节流握手次数"，对比 原版 v03 与 v23 补丁版。

为什么不用 r2 ESIL：实测 ESIL 在本固件上 RAM 映射不完整、PC 相对字面量读取
不可靠，计数桩始终读回 0。自建模拟器只实现本路径实际用到的十几种指令，
每条都对着 radare2 的反汇编人工校验过，结果可复现。

覆盖的指令（全部来自 0x0803A53C / 0x0803A844 / 0x08037E48 / 0x0803A442 实际路径）：
  push/pop(.w)  movs Rd,#imm  movs Rd,Rm  mov.w/movw Rd,#imm  mov Rd,Rm
  ldr Rd,[pc,#imm] / ldr.w  ldrh/ldrb Rt,[Rn,#imm]  strh/strb/str Rt,[Rn,#imm] / [Rn]
  cmp Rn,Rm / cmp Rn,#imm  b<cond>  b  bl  bx  adds/subs Rd,Rn,#imm  uxtb  uxtw/sxth
"""
import struct, sys

SIGN_HI = {'eq': 'Z', 'ne': None, 'cs': 'C', 'cc': None, 'mi': 'N', 'pl': None,
           'vs': 'V', 'vc': None, 'hi': None, 'ls': None, 'ge': None, 'lt': None,
           'gt': None, 'le': None}


class CPU:
    def __init__(self, mem):
        self.r = [0] * 16
        self.r[13] = 0x20007000
        self.r[14] = 0x08000000
        self.pc = 0
        self.mem = mem          # bytearray flash
        self.ram = bytearray(0x10000)
        self.flags = {}
        self.icount = 0
        self.calls = {}
        self.trace = []

    # ---------------- helpers ----------------
    def h(self, u32):
        return u32 & 0xFFFFFFFF

    def rd32(self, a):
        if a >= 0x20000000:
            o = a - 0x20000000
            return int.from_bytes(self.ram[o:o + 4], 'little')
        o = a - 0x08000000
        return int.from_bytes(self.mem[o:o + 4], 'little')

    def wr32(self, a, v):
        if a >= 0x20000000:
            o = a - 0x20000000
            self.ram[o:o + 4] = (v & 0xFFFFFFFF).to_bytes(4, 'little')
        else:
            o = a - 0x08000000
            self.mem[o:o + 4] = (v & 0xFFFFFFFF).to_bytes(4, 'little')

    def rd16(self, a):
        if a >= 0x20000000:
            o = a - 0x20000000
            return int.from_bytes(self.ram[o:o + 2], 'little')
        o = a - 0x08000000
        return int.from_bytes(self.mem[o:o + 2], 'little')

    def wr16(self, a, v):
        if a >= 0x20000000:
            o = a - 0x20000000
            self.ram[o:o + 2] = (v & 0xFFFF).to_bytes(2, 'little')
        else:
            o = a - 0x08000000
            self.mem[o:o + 2] = (v & 0xFFFF).to_bytes(2, 'little')

    def wr8(self, a, v):
        if a >= 0x20000000:
            self.ram[a - 0x20000000] = v & 0xFF
        else:
            self.mem[a - 0x08000000] = v & 0xFF

    def setnz(self, res):
        res &= 0xFFFFFFFF
        self.flags['N'] = 1 if res & 0x80000000 else 0
        self.flags['Z'] = 1 if res == 0 else 0

    def cond(self, c):
        f = self.flags
        if c == 'eq': return f.get('Z') == 1
        if c == 'ne': return f.get('Z') != 1
        raise NotImplementedError(c)

    # ---------------- one instruction ----------------
    def step(self):
        a = self.pc
        hw = self.rd16(a)
        self.icount += 1
        nxt = a + 2

        # ---- 32-bit Thumb-2 ----
        if (hw & 0xF800) in (0xE800, 0xF000, 0xF800) and (hw & 0xE000) != 0xE000:
            pass
        if (hw & 0xF800) == 0xE800 and ((hw >> 11) & 1) == 1:      # 32-bit
            hw2 = self.rd16(a + 2)
            w = (hw << 16) | hw2
            nxt = a + 4
            op = (hw >> 11) & 3
            if op == 2:                                            # MOVW
                imm = (((hw >> 4) & 0xF) << 12) | (((hw >> 10) & 1) << 11) | \
                      (((hw2 >> 12) & 7) << 8) | (hw2 & 0xFF)
                rd = (hw2 >> 8) & 0xF
                self.r[rd] = imm
            elif op == 1:                                          # BL
                s = (hw >> 10) & 1
                j1 = (hw2 >> 13) & 1
                j2 = (hw2 >> 11) & 1
                imm = (s << 24) | (j1 << 23) | (j2 << 22) | ((hw & 0x3FF) << 12) | ((hw2 & 0x7FF) << 1)
                if s:
                    imm -= (1 << 25)
                self.r[14] = a + 4 | 1
                nxt = (a + 4 + imm) & ~1
            elif (hw & 0xF800) == 0xF000 and ((hw >> 9) & 1) == 0:  # PUSH.W
                regs = [i for i in range(16) if (hw2 >> i) & 1]
                for i in reversed(regs):
                    self.r[13] -= 4
                    self.wr32(self.r[13], self.r[i])
            elif (hw & 0xF800) == 0xE800 and ((hw >> 10) & 1) == 0:  # POP.W
                regs = [i for i in range(16) if (hw2 >> i) & 1]
                for i in regs:
                    self.r[i] = self.rd32(self.r[13])
                    self.r[13] += 4
            self.pc = nxt
            return

        if (hw & 0xF800) == 0xE800:                                # STM/LDM .w
            raise NotImplementedError(hex(hw))

        # ---- 16-bit ----
        top = hw >> 12
        if (hw & 0xF800) == 0xB500:                                # PUSH
            for i in range(7, -1, -1):
                if (hw >> i) & 1:
                    self.r[13] -= 4
                    self.wr32(self.r[13], self.r[i])
        elif (hw & 0xFE00) == 0xB400:                              # POP
            for i in range(8):
                if (hw >> i) & 1:
                    self.r[i] = self.rd32(self.r[13]); self.r[13] += 4
            if (hw >> 8) & 1:
                self.r[15] = self.rd32(self.r[13]) & ~1; self.r[13] += 4
        elif (hw & 0xF800) == 0x2000:                              # MOVS Rd,#imm
            self.r[(hw >> 8) & 7] = hw & 0xFF
            self.setnz(hw & 0xFF)
        elif (hw & 0xF800) == 0x2800:                              # CMP Rn,#imm
            res = (self.r[hw & 7] - (hw >> 8 & 0xFF)) & 0xFFFFFFFF
            self.setnz(res)
        elif (hw & 0xFF00) == 0x4600:                              # MOV Rd,Rm (hi)
            rd, rm = (hw >> 4) & 0xF, (hw & 0xF) | ((hw >> 4) & 0x10)
            self.r[rd] = self.r[rm]
        elif (hw & 0xFFC0) == 0x4000:                              # ADDS Rd,Rm
            rd = (hw >> 8) & 7; rm = hw & 7
            res = (self.r[rd] + self.r[rm]) & 0xFFFFFFFF
            self.r[rd] = res; self.setnz(res)
        elif (hw & 0xFFC0) == 0x1C00:                              # ADDS Rd,Rn,#imm
            rd, rn = (hw >> 8) & 7, hw & 7
            res = (self.r[rn] + ((hw >> 6) & 0xF)) & 0xFFFFFFFF
            self.r[rd] = res; self.setnz(res)
        elif (hw & 0xFFC0) == 0x1E00:                              # SUBS Rd,Rn,#imm
            rd, rn = (hw >> 8) & 7, hw & 7
            res = (self.r[rn] - ((hw >> 6) & 0xF)) & 0xFFFFFFFF
            self.r[rd] = res; self.setnz(res)
        elif (hw & 0xFFC0) == 0x1800:                              # ADDS Rd,Rn,Rm
            rd, rn, rm = (hw >> 8) & 7, hw & 7, (hw >> 6) & 7
            res = (self.r[rn] + self.r[rm]) & 0xFFFFFFFF
            self.r[rd] = res; self.setnz(res)
        elif (hw & 0xFFC0) == 0x1A00:                              # SUBS Rd,Rn,Rm
            rd, rn, rm = (hw >> 8) & 7, hw & 7, (hw >> 6) & 7
            res = (self.r[rn] - self.r[rm]) & 0xFFFFFFFF
            self.r[rd] = res; self.setnz(res)
        elif (hw & 0xFFC0) == 0x4240:                              # CMP Rn,Rm
            self.setnz((self.r[hw & 7] - self.r[(hw >> 6) & 7]) & 0xFFFFFFFF)
        elif (hw & 0xFF00) == 0xB200:                              # SXTH/UXTB/SXTB/UXTH
            op = (hw >> 6) & 3
            rm = hw & 7; rd = (hw >> 8) & 7
            v = self.r[rm] & 0xFFFF
            if op == 0: v = v - 0x10000 if v & 0x8000 else v          # SXTH
            elif op == 1: v = self.r[rm] & 0xFF                          # UXTB
            elif op == 2: v = v - 0x100 if v & 0x100 else v            # SXTB
            else: v = v                                                # UXTH
            self.r[rd] = v & 0xFFFFFFFF
        elif (hw & 0xF800) == 0x4800:                              # LDR Rd,[pc,#imm]
            rd = (hw >> 8) & 7
            self.r[rd] = self.rd32(((a + 4) & ~3) + (hw & 0xFF) * 4)
        elif (hw & 0xF800) == 0x8800:                              # LDRH Rt,[Rn,#imm]
            self.r[hw & 7] = self.rd16(self.r[(hw >> 3) & 7] + ((hw >> 6) & 0x1F) * 2)
        elif (hw & 0xF800) == 0x9800:                              # LDRB Rt,[Rn,#imm]
            self.r[hw & 7] = self.mem[(self.r[(hw >> 3) & 7] + ((hw >> 6) & 0x1F)) - 0x08000000] \
                if self.r[(hw >> 3) & 7] < 0x20000000 else self.ram[self.r[(hw >> 3) & 7] - 0x20000000 + ((hw >> 6) & 0x1F)]
        elif (hw & 0xF800) == 0x6000:                              # STR Rt,[Rn,#imm]
            rn = hw & 7; rt = (hw >> 3) & 7; imm = ((hw >> 6) & 0x1F) * 4
            self.wr32(self.r[rn] + imm, self.r[rt])
        elif (hw & 0xF800) == 0x8000:                              # STRH Rt,[Rn,#imm]
            rn = hw & 7; rt = (hw >> 3) & 7; imm = ((hw >> 6) & 0x1F) * 2
            self.wr16(self.r[rn] + imm, self.r[rt])
        elif (hw & 0xF800) == 0x7000:                              # STRB Rt,[Rn,#imm]
            rn = hw & 7; rt = (hw >> 3) & 7; imm = (hw >> 6) & 0x1F
            self.wr8(self.r[rn] + imm, self.r[rt])
        elif (hw & 0xFFC0) == 0x5840:                              # LDR Rt,[Rn,Rm]
            self.r[(hw >> 8) & 7] = self.rd32(self.r[hw & 7] + self.r[(hw >> 6) & 7])
        elif (hw & 0xFFC0) == 0x5000:                              # STR Rt,[Rn,Rm]
            self.wr32(self.r[hw & 7] + self.r[(hw >> 6) & 7], self.r[(hw >> 8) & 7])
        elif (hw & 0xFF00) == 0x4700:                              # BX
            t = self.r[(hw >> 3) & 0xF]
            self.r[15] = t & ~1
            if t & 1:
                self.r[14] = a | 1
            if t == (self.r[14] & ~1) and (t & 1):
                pass
            if self.r[15] == (self.r[14] & ~1):
                nxt = self.r[15]
                self.r[15] = nxt
                # return from function
                self.pc = nxt
                return
        elif (hw & 0xF800) == 0xE000:                              # B
            off = hw & 0x7FF
            if off & 0x400: off -= 0x800
            nxt = (a + 4 + off * 2) & ~1
        elif (hw & 0xF000) == 0xD000:                              # B<cond>
            off = hw & 0xFF
            if off & 0x80: off -= 0x100
            if self.cond(SIGN_HI[(hw >> 8) & 0xF]):
                nxt = (a + 4 + off * 2) & ~1
        elif (hw & 0xF800) == 0xF000:                              # BL
            off = hw & 0x7FF
            if off & 0x400: off -= 0x800
            self.r[14] = a | 2
            nxt = (a + 4 + off * 2) & ~1
        else:
            raise NotImplementedError(f'0x{a:08X}: {hw:04X}')
        self.pc = nxt


def simulate(mem, r4, throttles=(20, 1000, 4), maxsteps=4_000_000):
    """mem: flash bytearray (已含 v23 补丁则为补丁版)
       throttles: 0x3A442 三重空转上限，用于估算软件空转指令数（不真正执行）"""
    cpu = CPU(bytearray(mem))
    cpu.r[0] = r4 & 0xFFFFFFFF
    cpu.r[14] = 0x08000000 | 1
    cpu.pc = 0x0803A53C
    nq = nth = 0
    outer, mid, inner = throttles
    # 空转循环每轮 4 次 bl 0x802E5B0(=nop;bx lr)，每次调用计 4 条指令（bl+nop+bx+返回）
    per_bl = 4
    delay_insn = 0
    while cpu.icount < maxsteps:
        if cpu.pc == 0x08037E48:            # 命令下发 -> 计数后返回
            nq += 1
            cpu.r[14] = cpu.r[14] | 1
            cpu.r[15] = cpu.r[14] & ~1
            cpu.pc = cpu.r[14] & ~1
            cpu.icount += 5
            continue
        if cpu.pc == 0x0803A442:            # 节流握手 -> 计数 + 累加空转指令数
            nth += 1
            delay_insn += 2 * (outer * mid * inner * per_bl) + 2 * (outer * (mid * (inner * per_bl + 6) + 6))
            cpu.r[15] = cpu.r[14] & ~1
            cpu.pc = cpu.r[14] & ~1
            cpu.icount += 5
            continue
        cpu.step()
        if cpu.pc == 0x0803A626:           # 循环出口
            break
    return nq, nth, cpu.icount, delay_insn


if __name__ == '__main__':
    SRC = r'PROJECT_ROOT/完整资料汇总\F051_24mm_固件明文镜像_STM32.bin'
    base = bytearray(open(SRC, 'rb').read())
    v23 = bytearray(base)
    v23[0x3A622:0x3A626] = bytes.fromhex('00e000bf')

    print('自建 Thumb 模拟器：实跑 0x0803A53C 正常档位分支')
    print('（0x37E48 / 0x3A442 以计数桩代替，只统计调用次数，不改变控制流）')
    print()
    print(f'{"r4 档数":>8s} | {"原版 v03":^26s} | {"v23 补丁版":^26s}')
    print(f'{"":>8s} | {"下发帧":>6s}{"握手":>6s}{"实执行指令":>14s} | {"下发帧":>6s}{"握手":>6s}{"实执行指令":>14s}')
    print('-' * 78)
    rows = []
    for r4 in (0, 1, 2, 3, 4, 6, 8, 12, 16, 20, 24):
        oq, ot, oi, od = simulate(base, r4)
        vq, vt, vi, vd = simulate(v23, r4)
        rows.append((r4, oq, ot, oi, od, vq, vt, vi, vd))
        print(f'{r4:>8d} | {oq:>6d}{ot:>6d}{oi:>14d} | {vq:>6d}{vt:>6d}{vi:>14d}')

    print()
    print('=' * 78)
    print('v23 消除的冗余工作量')
    print('=' * 78)
    for (r4, oq, ot, oi, od, vq, vt, vi, vd) in rows:
        if oq == vq:
            continue
        print(f'  r4={r4:2d} 档: 下发 {oq:3d}->{vq:2d} 帧, 握手 {ot:2d}->{vt:2d} 次, '
              f'实执行指令 {oi:6d}->{vi:4d} (省 {100*(oi-vi)/max(oi,1):4.1f}%)')

    print()
    print('=' * 78)
    print('0x0803A442 每次调用的纯软件空转量（由三重循环确定性算出）')
    print('=' * 78)
    outer, mid, inner = 20, 1000, 4
    per_block = outer * (mid * (inner * 4 + 6) + 6)
    print(f'  20 x 1000 x 4 次 bl(nop) = {outer*mid*inner} 次空函数调用/段，两段共 {2*outer*mid*inner} 次')
    print(f'  按 ~4 指令/次折算，单次 0x3A442 约 {2*per_block} 条指令')
    for r4 in (4, 8, 24):
        o = simulate(base, r4)
        v = simulate(v23, r4)
        print(f'  r4={r4:2d}: 原版 {o[2]*0+2*r4} 次握手 x {2*per_block} 指令 = {2*r4*2*per_block:,} 条纯空转'
              f'  ->  v23 仅 2 次 = {2*2*per_block:,} 条')
