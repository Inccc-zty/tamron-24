#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""proto_sim.py — E 口协议层仿真模型（不改 lens_sim.py）

【职责】
  1. make_frame()：按固件权威定义构造一帧（0xF0 | len LE16 | ch | subtype | 命令流 | sum16 LE16 | 0x55）
  2. push_frame()：把帧写进固件接收缓冲区，模拟硬件帧组装器
  3. inject()：调用固件自己的「帧整备 0x08034988」+「校验与命令分发 0x0803D2D0」
     —— 帧整备、校验、命令分发全部是固件代码，Python 只提供字节和节拍

【帧格式（实证来源）】
  0x08034988 帧整备：
      src[0] = 0xF0
      src[1..2] = len (LE16)
      src[3] = 通道码 (ch1/3 -> 1, ch4 -> 3)
      src[4] = subtype (ch1/3 取 [0x20001E70])
      sum16 = Σ src[1 .. len-4]  （循环 r4=1..len-4）
      end = src + len - 3;  end[0..1] = sum16;  end[2] = 0x55
      槽 = 0x200077F4 + ch*16:  [+0]=4 [+4]=len [+6]=0 [+0xA]=0 [+0xC]=src
      [0x20001DB0] = 槽;  [0x200082F8] = 1
    ★ 搬运器会**重写信封并重算 sum16** —— 所以注入时校验字节可随意，
      负例测试必须绕过搬运器（注入后再篡改，然后直接调校验器）

  0x0803D2D0 校验器：
      sb = ldrh[src+1] - 3          -> end
      r5 = ldrh[src+1] - 8          -> 命令流长度
      fp = src + 5                  -> 命令流起点
      end[2] != 0x55 -> 槽+0xA = 1  (坏尾)
      src[0] != 0xF0 -> 槽+0xA = 2  (坏头)
      sum16 不符     -> 槽+0xA = 3  (校验失败)
      命令循环: cmd=[fp]; handler=事件表[0x0804C568+cmd*4]; r4=handler(fp); fp+=r4
      成功 -> 槽[0] = 1
"""
import struct
import sys

import lens_sim as L
from unicorn import *
from unicorn.arm_const import *

# ---- 关键地址 ----
SAFE = 0x0802E41C

# 接收缓冲区（ch1 / ch2）
BUF = {1: 0x20007070, 2: 0x20007170}
PTRV = {1: 0x20001DC8, 2: 0x20001DCC}
RESETV = {1: 0x200084C4, 2: 0x200084C8}
SLOT_BASE = 0x200077F4          # 槽表: +ch*16
SLOT_CUR = 0x20001DB0           # class12 当前槽指针
EPORT = 0x40013400              # E 口外设

# 固件函数
FN_PREPARE = 0x08034988         # 帧整备（重写信封+校验+注册槽）
FN_VERIFY = 0x0803D2D0          # 校验 + 命令流分发
FN_IRQ46 = 0x08032050           # IRQ46 入口
FN_CMDARRIVE1 = 0x080340E0      # 通道1 命令到达
FN_CLASS12 = 0x0803D4D2         # 1ms 轮询（帧校验节拍）
FN_RESOLVE = 0x08049236         # 字段描述符解析: 0xEE<<24|off -> 0x20001E80+off

# 协议状态字段
DEV_STATE = 0x20001DE0          # 设备状态（2=就绪）
EPORT_STATE = 0x20001DE8        # E 口状态（1=可收帧）
TX_SEL = 0x20001DEC             # TX 组包选择子
GATE = 0x20001E7B               # 命令到达门控（1=放行）
CMD_CB = 0x2000848C             # 命令回调指针（boot 后 0x0803D5F9）
SUBTYPE_SRC = 0x20001E70        # subtype 来源

# 字段表（ch1）
FIELD_TBL = 0x20007B58          # [0]=状态, [+i*4]=第 i 字段指针
FIELD_TBL2 = 0x20007D38         # ch2
FIELD_HDR = 0x20008044          # 解析器拷 17 字节命令头到这
FIELD_BITMAP = 0x20006BE6       # 存在性位图输出
FIELD_BASE = 0x20001E80         # 字段描述符基址（地址 = 基址 + (desc & 0xFFFF)）


class ProtoSim:
    """协议层封装：boot → 构造帧 → 注入 → 查询状态"""

    def __init__(self, fw_path='fw_F051_ver03.bin', verbose=False):
        self.sim = L.LensSim(fw_path, verbose=verbose, inject_iris=False)
        self.uc = self.sim.uc
        self.REGSAVE = [UC_ARM_REG_R4, UC_ARM_REG_R5, UC_ARM_REG_R6, UC_ARM_REG_R7,
                        UC_ARM_REG_R8, UC_ARM_REG_R9, UC_ARM_REG_R10, UC_ARM_REG_R11,
                        UC_ARM_REG_R12, UC_ARM_REG_LR, UC_ARM_REG_XPSR]
        self.STOP = [False]
        self.booted = False
        self._hook()

    # ---------- 基础读写 ----------
    def rd(self, a, n=4):
        try:
            return int.from_bytes(self.uc.mem_read(a, n), 'little')
        except UcError:
            return -1

    def wr(self, a, v, n=4):
        self.uc.mem_write(a, (v & ((1 << (n * 8)) - 1)).to_bytes(n, 'little'))

    def rd32s(self, a):
        v = self.rd(a, 4)
        return v - (1 << 32) if v >= (1 << 31) else v

    # ---------- 节拍 ----------
    def _hook(self):
        uc = self.uc

        def on_code(u, addr, size, user):
            if addr == SAFE:
                self.STOP[0] = True
                u.emu_stop()

        uc.hook_add(UC_HOOK_CODE, on_code, begin=SAFE, end=SAFE)

    def step(self, n=2000):
        self.STOP[0] = False
        pc = self.uc.reg_read(UC_ARM_REG_PC)
        try:
            self.uc.emu_start(pc | 1, 0, 0, n)
        except UcError as e:
            if e.errno not in (UC_ERR_READ_UNMAPPED, UC_ERR_WRITE_UNMAPPED,
                               UC_ERR_FETCH_UNMAPPED):
                return False
        self.sim.cycles += n
        self.sim._refresh_devices()
        return True

    def to_safe(self, lim=9000):
        for _ in range(lim):
            if self.uc.reg_read(UC_ARM_REG_PC) == SAFE:
                return True
            self.STOP[0] = False
            if not self.step(2000):
                break
            if self.STOP[0]:
                return True
        return False

    def call(self, addr, args=(), limit=3000):
        """调用固件函数：保存 r4-r12/LR/XPSR/SP，只留 r0 返回值

        铁律：绝不能污染主循环 r4（槽索引），否则主循环算出越界地址伪装成崩溃。
        """
        keep = {r: self.uc.reg_read(r) for r in self.REGSAVE}
        sp = self.uc.reg_read(UC_ARM_REG_SP)
        for i, v in enumerate(args):
            self.uc.reg_write(UC_ARM_REG_R0 + i, v)
        ret, ok = -1, False
        self.uc.reg_write(UC_ARM_REG_LR, SAFE | 1)
        self.uc.reg_write(UC_ARM_REG_PC, addr | 1)
        for _ in range(limit):
            self.STOP[0] = False
            if not self.step(1000):
                break
            if self.STOP[0]:
                ret = self.uc.reg_read(UC_ARM_REG_R0)
                ok = True
                break
        self.uc.reg_write(UC_ARM_REG_SP, sp)
        for r, v in keep.items():
            self.uc.reg_write(r, v)
        return ok, ret

    # ---------- boot ----------
    def boot(self):
        uc = self.uc
        uc.reg_write(UC_ARM_REG_MSP, struct.unpack('<I', self.sim.fw[0:4])[0])
        uc.reg_write(UC_ARM_REG_PC, 0x08003450)
        uc.reg_write(UC_ARM_REG_XPSR, 0)
        ok = self.to_safe()
        self.booted = ok
        return ok

    # ---------- 帧构造 ----------
    @staticmethod
    def make_frame(ch, payload, subtype=0):
        """构造一帧。payload = 命令流字节（不含信封）。

        帧 = F0 | len(LE16) | ch | subtype | payload | sum16(LE16) | 55
        len = 5 + len(payload) + 3
        sum16 = Σ frame[1 .. len-4]
        """
        n = len(payload)
        total = n + 8
        f = bytearray(total)
        f[0] = 0xF0
        struct.pack_into('<H', f, 1, total)
        f[3] = ch & 0xFF
        f[4] = subtype & 0xFF
        f[5:5 + n] = bytes(payload)
        s = 0
        for b in f[1:total - 3]:          # f[1 .. len-4]
            s = (s + b) & 0xFFFF
        struct.pack_into('<H', f, total - 3, s)
        f[total - 1] = 0x55
        return bytes(f)

    @staticmethod
    def frame_sum16(frame):
        total = struct.unpack_from('<H', frame, 1)[0]
        s = 0
        for b in frame[1:total - 3]:
            s = (s + b) & 0xFFFF
        return s

    # ---------- 注入 ----------
    def push_frame(self, ch, frame):
        """模拟硬件帧组装器：整帧写进缓冲区，指针停在 end+3（= base+len-3）"""
        base = BUF[ch]
        self.uc.mem_write(base, frame)
        self.wr(PTRV[ch], base + len(frame) - 3)
        # 硬件侧置中断状态位（mask = 1<<(ch-1)）
        self.sim.dev[EPORT + 0x10] = self.sim.dev.get(EPORT + 0x10, 0) | (1 << (ch - 1))
        try:
            self.uc.mem_write(EPORT + 0x10,
                              struct.pack('<I', self.sim.dev[EPORT + 0x10]))
        except UcError:
            pass

    def inject(self, ch, payload, subtype=0, use_prepare=True, verify=True):
        """完整注入：构造帧 → 写缓冲 → 帧整备 → 校验/分发

        返回 dict：帧、整备结果、校验结果、槽状态
        """
        frame = self.make_frame(ch, payload, subtype)
        self.push_frame(ch, frame)
        out = {'frame': frame, 'len': len(frame)}

        # 1) 帧整备（固件自己的代码：重写信封 + 算 sum16 + 注册槽）
        if use_prepare:
            ok, ret = self.call(FN_PREPARE, [ch, BUF[ch], len(frame)])
            out['prepare_ok'], out['prepare_ret'] = ok, ret

        # 2) 校验 + 命令流分发
        slot = SLOT_BASE + ch * 16
        out['slot_before'] = [self.rd(slot + o, 1 if o == 0 else 4)
                              for o in (0, 4, 6, 0xA, 0xC)]
        if verify:
            ok, ret = self.call(FN_VERIFY, [slot])
            out['verify_ok'], out['verify_ret'] = ok, ret
        out['slot_after'] = {'state': self.rd(slot, 1),
                             'len': self.rd(slot + 4, 2),
                             'err': self.rd(slot + 0xA, 1),
                             'src': self.rd(slot + 0xC)}
        return out

    # ---------- 协议状态 ----------
    def resolve(self, desc):
        """调用固件字段描述符解析器 0x08049236"""
        ok, ret = self.call(FN_RESOLVE, [desc])
        return ret if ok else -1

    def dump_fields(self, ch=1):
        tbl = FIELD_TBL if ch == 1 else FIELD_TBL2
        return [(i, self.rd(tbl + i * 4)) for i in range(0, 20)]

    def dump_slots(self, n=8):
        out = []
        for s in range(n):
            a = SLOT_BASE + s * 16
            out.append((s, self.rd(a, 1), self.rd(a + 4, 2), self.rd(a + 6, 2),
                        self.rd(a + 0xA, 1), self.rd(a + 0xC)))
        return out

    def state(self):
        return {
            'dev': self.rd(DEV_STATE),
            'eport': self.rd(EPORT_STATE, 1),
            'txsel': self.rd(TX_SEL, 1),
            'gate': self.rd(GATE, 1),
            'cb': self.rd(CMD_CB),
            'subtype_src': self.rd(SUBTYPE_SRC, 2),
            'ptr1': self.rd(PTRV[1]),
            'reset1': self.rd(RESETV[1]),
            'phase': self.rd(0x20008577, 1),
            'tgt': self.rd(0x200027A0, 2),
            'mode': self.rd(0x20006DD4 + 0x10, 2),
        }


if __name__ == '__main__':
    ps = ProtoSim(sys.argv[1] if len(sys.argv) > 1 else 'fw_F051_ver03.bin')
    print('boot:', ps.boot())
    st = ps.state()
    for k, v in st.items():
        print('  %-12s %s' % (k, hex(v) if isinstance(v, int) else v))
    print()
    f = ps.make_frame(1, [0x0A] + [0xFF] * 16)
    print('最小帧 (%d B):' % len(f), f.hex(' '))
    print('sum16 自算 = 0x%04X  帧内 = 0x%04X'
          % (ps.frame_sum16(f), struct.unpack_from('<H', f, len(f) - 3)[0]))
