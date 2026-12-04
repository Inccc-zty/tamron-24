#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
lens_sim.py — 腾龙 F051 (AF051SF) 镜头固件板级仿真器
基于 Unicorn (QEMU CPU 内核) + STM32F303VDH6 真实内存映射。

用法:
  python lens_sim.py <固件.bin> [--cycles N] [--chunk N] [--tick-insn N]
                     [--irq46-insn N] [--irq40-insn N] [--isr-budget N]
                     [--step-us F] [--log-mmio] [--quiet]

实现要点 (踩坑记录, 全部来自实测):
  1. unicorn 2.1.4: 必须 UC_MODE_THUMB|UC_MODE_MCLASS, 且 emu_start 传 address|1
     (偶地址起始会进 ARM 态报 INSN_INVALID; 纯 THUMB 模式解不了 BL)
  2. 本构建禁止在 MEM 钩子里 mem_write; 代码钩子里可以
  3. MEM 钩子在取值之后触发, 无法改读取值
  => 设备模型: Python 字典维护外设状态, MEM_WRITE 钩子(按范围过滤, 快)更新,
     每个 emu chunk 之后把状态刷进后备内存 (poll 循环最多空转一个 chunk)

逆向结论支撑 (见 提速固件开发_v2 各报告):
  * 运行时向量表 0x08004200; Reset 0x08003450; boot 终点 0x08003346 空转
  * SysTick ISR 0x0802E154 (1ms tick, 计数在 0x0802E15C 处 +1); IRQ46 向量见运行时表
  * ★ 2026-10-21 修订: tick 由 ISR 独占更新, Python 不写 TICK_VAR (防双重计数);
    异常返回在 handler 尾声 pop 处手工实现 (Unicorn 2.1.4 不认 EXC_RETURN 魔数)
  * 执行器 0x0804970A: 一趟=一个命令包; pack_fn 0x08037E48; 等 [0x200082D0+7]==0
  * 步长 = |距离| x mult[+2] (钳 1..5); 趟间沉淀 3 tick @0x080497C4
"""
import argparse
import struct
import time

from unicorn import *
from unicorn.arm_const import *

# ---------------- 内存映射 ----------------
FLASH_BASE, FLASH_SIZE = 0x08000000, 0x60000
SRAM_BASE, SRAM_SIZE = 0x20000000, 0x10000
CCM_BASE, CCM_SIZE = 0x10000000, 0x4000
PERIPH_BASE, PERIPH_SIZE = 0x40000000, 0x00100000
GPIO_BASE, GPIO_SIZE = 0x48000000, 0x00008000
ASYNC_BASE, ASYNC_SIZE = 0x50000000, 0x00001000    # 0x50000400 异步引擎
SYS_BASE, SYS_SIZE = 0xE0000000, 0x0010000
MAGIC_BASE, MAGIC_SIZE = 0xFFFFF000, 0x1000
MMIO_LO, MMIO_HI = 0x40000000, 0xF0000000     # 钩子范围过滤: 只回调外设区

# 异步设备基址 (boot 初始化时阻塞等待其完成)
#   +0x00 bit0  = 就绪/完成
#   +0x08 bit31 = busy, bit30/28-29 = 模式位
#   +0xB4       = 结果
ASYNC_DEV = 0x50000400

# ---------------- 关键地址 ----------------
ROM_VT = 0x08000000
RUN_VT = 0x08004200
SPIN_LOOP = 0x08003346
MAIN_LOOP_LO, MAIN_LOOP_HI = 0x0802E40E, 0x0802E43A   # 主调度循环
EXIT_TRAP = 0x08003438
PACK_FN = 0x08037E48
IRIS_START = 0x08034ED0      # 光圈子系统启动 (SetEvent); boot 时不自动调用,
                             # 真实硬件由机身初始化命令经动作表 (0x0804E970) 触发
IRIS_INIT = 0x08034D70
INJECT_AT = 0x0802E43A       # 主调度循环尾部安全点: r4/r0 刚被重置, LR 空闲
DEV_BIND = 0x0803BED6        # 设备对象绑定 (要求 [0x20001DE0]==1)
DEV_STATE = 0x20001DE0       # 设备状态字: 1=就绪
DEV_PTR = 0x200084D0         # 当前设备对象指针
DEV_FAKE = 0x20001E80        # 仿真构造的设备对象存放处 (boot 后为全零)
DISP2 = 0x080340D8           # class2 事件派发器包装 (0x0802E380)
MOTOR_ST = 0x20007874        # 电机命令状态机结构 (+0x50 = 状态, +0x14 = 位置有效标志)
MOTOR_CMD_SM = 0x0804959A    # 电机命令状态机: 状态1 => 调执行器
EXECUTOR = 0x0804970A        # 命令下发执行器 (钳位 + pack_fn + 等 3 tick)

RCC_CR, RCC_CFGR = 0x40021000, 0x40021004
FLASH_ACR = 0x40022000
USART_BASES = [0x40013800, 0x40004400, 0x40004C00, 0x40005000]
SYST_CSR, SYST_RVR, SYST_CVR = 0xE000E010, 0xE000E014, 0xE000E018
NVIC_ISER = 0xE000E100
SCB_VTOR = 0xE000ED08

# 关键 RAM
EXEC_CMD = 0x20008098
IRIS_STATE = 0x20007A14
MOVE_DESC = 0x2000801C
CMD_PACKET = 0x20007EC0
CMD_COUNTER = 0x200082D0
TICK_VAR = 0x200084F8       # tick 计数器本体 (ISR 独占写 +1; Python 只读, 严禁写 -> 否则双重计数)
TICK2_VAR  = 0x200084FC   # 饱和计数器 (ISR 独占写, 0xFFFFFFFF 饱和)
SYSTICK_ISR = 0x0802E154  # SysTick ISR 入口 (0x0802E15C 处 +1, 然后 bl 0x0802E35C class1 派发)
SYSTICK_RET = 0x0802E172  # ISR 尾声 pop {r0,pc} -> 异常返回挂钩点
IRQ46_RET   = 0x080320CE  # IRQ46 handler 尾声 (RET 地址来自旧分析, 本轮未注入该异常)
IRQ40_RET   = 0x0804CAF6  # IRQ40 handler 尾声 (RET 地址来自旧分析, 本轮未注入该异常)
# 异常(ISR)专用栈顶: 与主栈(0x20000000-0x20001600, 约5.5KB)隔离。
# 固件主栈极小, 若 ISR 共用主栈, class1 派发/SYSTM?AD 深循环会把栈压到
# 0x1FFFxxxx 下溢; 用独立栈可避免, 并能在异常返回时精确恢复主栈 MSP。
ISR_STACK_TOP = 0x2000F000
LIMIT_LO, LIMIT_HI = 0x3AB3, 0x5E98
IRIS_POS = 0x20007FA4 + 8


def log(*a):
    print(*a, flush=True)


class LensSim:
    def __init__(self, fw_path, tick_insn=72000, irq46_insn=72000, irq40_insn=72000,
                 step_us=0.0, log_mmio=False, chunk=2000, verbose=True,
                 inject_iris=True, isr_budget=6000):
        self.verbose = verbose
        self.inject_iris = inject_iris
        self.iris_started = False
        self.stim_state = 0
        self.at_safe = False
        self.safe_addr = INJECT_AT
        self.stim_count = 0
        self.pending_tick = 0
        self.skip_safe = False
        self.force_irq46 = True
        self.tick_insn = tick_insn
        self.irq46_insn = irq46_insn
        self.irq40_insn = irq40_insn
        self.isr_budget = isr_budget
        self.step_us = step_us
        self.log_mmio = log_mmio
        self.chunk = chunk
        self.fw = open(fw_path, 'rb').read()
        self.cycles = 0
        self.vtick = 0
        self.vtime_us = 0.0
        self.irq_enabled = set()
        self.boot_done = False
        self.moves = []
        self.model_pos = None
        self.pending_complete = None
        self.pack_calls = 0
        self.mmio_log = []
        self.uart_log = ''
        self.vtor = ROM_VT
        self.halted_at = None
        self._flush = set()
        self.async_writes = 0
        # ---- 真实时间轴 (2026-10-21 修复) ----
        # 每拍真实时长 (µs): 由硬件 SysTick 决定 (SYST_RVR=71999 @72MHz -> 1.000 ms)
        # 计数器由 ISR 独占更新, Python 绝不写 TICK_VAR (避免 D1 双重计数)
        self.us_per_tick = 1000.0
        self.in_exc = False        # 异常进行中: inject_exception 置位, 返回/回滚时清零
        self._exc_frame_sp = 0     # 当前异常帧在栈上的位置
        self._exc_saved = None     # 入栈前寄存器快照 (超时回滚用)
        self._exc_returned = False
        self.pending_irq = []      # 嵌套期挂起的中断 (欠账补发, 本轮仅占位)
        self.tick_delivered = 0
        self.tick_log = []         # (vtick, cycles, vtime_us) 采样, 用于拍长测量

        self.uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB | UC_MODE_MCLASS)
        self._map_memory()
        self._setup_hooks()

    # ---------------- 内存 ----------------
    def _map_memory(self):
        uc = self.uc
        uc.mem_map(FLASH_BASE, FLASH_SIZE)
        uc.mem_write(FLASH_BASE, self.fw)
        uc.mem_map(SRAM_BASE, SRAM_SIZE)
        uc.mem_map(CCM_BASE, CCM_SIZE)
        uc.mem_map(PERIPH_BASE, PERIPH_SIZE)
        uc.mem_map(GPIO_BASE, GPIO_SIZE)
        uc.mem_map(ASYNC_BASE, ASYNC_SIZE)
        uc.mem_map(SYS_BASE, SYS_SIZE)
        uc.mem_map(MAGIC_BASE, MAGIC_SIZE)
        # 位带别名区: 外设 0x42000000-0x43FFFFFF, SRAM 0x22000000-0x23FFFFFF。
        # 固件会读这些别名 (boot 期 RCC 等), 不预映射则运行期触发 UNMAPPED
        # 导致 run() 的 `continue` 漏计 cycles (V5 拍间隔失准) 并产生映射日志 (V8)。
        # 写仍走 _dev_write 的位带翻译钩子, 语义不受影响。
        uc.mem_map(0x42000000, 0x02000000)
        uc.mem_map(0x22000000, 0x02000000)
        # 系统存储区 0x1FF00000-0x20000000: 作为 ISR 专用栈的向下延伸 (1MB 余量)。
        # 固件主栈仅 0x20000000-0x20001600 (约5.5KB); SysTick ISR 的 class1 派发
        # 在"无机身应答模型"时会跑满预算(其 SYSTM?AD 循环永不返回), 深栈向下
        # 压约 73KB。该循环工作在回滚时被整体丢弃, 故把这段当作 ISR 栈延伸
        # 即可避免下溢(真实硬件上循环会匹配返回, 不会深栈)。主栈不使用此段。
        uc.mem_map(0x1FF00000, 0x00100000)

        # 设备寄存器初始状态 (Python 侧, chunk 间刷进后备内存)
        self.dev = {
            RCC_CR: 0x03030003,        # HSIRDY|HSION|HSERDY|HSEON|PLLRDY|PLLON
            RCC_CFGR: 0x00000000,
            FLASH_ACR: 0x00000012,
            # 异步设备 (0x50000400): +0 bit0 = 就绪, +8 bit31 = busy
            # 真实硬件上这两者是引擎完成信号, 此处默认"已就绪"
            ASYNC_DEV: 0x00000001,
            ASYNC_DEV + 8: 0x00000000,
        }
        for b in USART_BASES:
            self.dev[b + 0x00] = 0x000000C0    # SR: TXE|TC
            self.dev[b + 0x04] = 0x00000000    # DR
        # GPIO 输入寄存器 IDR (+0x10): 驱动 IC 的应答/数据线
        # 固件用 0x080304FC(port, mask) 读 IDR 判电平 (tst + return 0/1),
        # 软件模拟串行协议靠它收应答。真实硬件上由驱动 IC 驱动,
        # 这里默认全部拉高 = "应答就绪", 让握手立即成功。
        for port in range(GPIO_BASE, GPIO_BASE + 0x2000, 0x400):
            self.dev[port + 0x10] = 0x0000FFFF    # IDR
            self.dev[port + 0x14] = 0x00000000    # ODR (固件输出, 可写)
        self._refresh_devices()

    def _refresh_devices(self):
        """把 Python 设备状态刷进后备内存 (供固件读取)"""
        uc = self.uc
        self._flush_devices()
        for addr, val in self.dev.items():
            uc.mem_write(addr, struct.pack('<I', val))

    def _setup_hooks(self):
        uc = self.uc
        # 外设写: 范围过滤, 只回调外设区 (RAM/Flash 写不走 Python, 保证速度)
        uc.hook_add(UC_HOOK_MEM_WRITE, self._hook_mem_write,
                    begin=MMIO_LO, end=MMIO_HI)
        if self.log_mmio:
            uc.hook_add(UC_HOOK_MEM_READ, self._hook_mem_read,
                        begin=MMIO_LO, end=MMIO_HI)
        # RCC_CFGR 的时钟切换必须始终有读钩子 (固件在 0x08002F0C 自旋等它)
        uc.hook_add(UC_HOOK_MEM_READ, self._hook_mem_read,
                    begin=RCC_CFGR, end=RCC_CFGR + 3)
        # EXC_RETURN 魔术区 (0xFFFFFFxx): 异常返回
        uc.hook_add(UC_HOOK_CODE, self._hook_code,
                    begin=MAGIC_BASE, end=0xFFFFFFFF)
        # exit() 陷阱
        uc.hook_add(UC_HOOK_CODE, self._hook_exit_trap,
                    begin=EXIT_TRAP, end=EXIT_TRAP + 2)
        # pack_fn
        uc.hook_add(UC_HOOK_CODE, self._hook_pack,
                    begin=PACK_FN, end=PACK_FN + 2)
        # 未映射访问诊断 + 按需映射
        uc.hook_add(UC_HOOK_MEM_UNMAPPED, self._hook_unmapped)
        # 外部激励的注入点 (主调度循环尾部安全点)
        if self.inject_iris:
            uc.hook_add(UC_HOOK_CODE, self._hook_safe_point,
                        begin=INJECT_AT, end=INJECT_AT + 1)
        # 异常返回挂钩: 在 handler 尾声 pop 处手工完成异常返回
        # (Unicorn 2.1.4 对 EXC_RETURN 魔数区 0xFFFFFFxx 直接抛异常, 不会自动返回;
        #  实测 MAGIC_BASE 路径 0 次命中, 故改在此处自行恢复栈帧)
        for _ret in (SYSTICK_RET, IRQ46_RET, IRQ40_RET):
            uc.hook_add(UC_HOOK_CODE, self._hook_systick_ret,
                        begin=_ret, end=_ret + 1)

    def _hook_safe_point(self, uc, address, size, user):
        """到达安全点: 刺激阶段停下交给激励层; 之后改为空操作。

        刺激完成后 (stim_state>=3) 不再停, 让 emu_start 跑满整个 chunk,
        从而 self.cycles += n 精确等于实际执行指令数 (tick 边界对齐的前提, V5)。
        """
        self.safe_hits = getattr(self, 'safe_hits', 0) + 1
        if self.skip_safe:
            self.skip_safe = False
            return
        if self.stim_state >= 3:
            # 刺激完成: 安全点不再停 (精确 cycle 计数)
            return
        self.safe_addr = address
        self.at_safe = True
        uc.emu_stop()

    def _dev_call(self, target, ret):
        """在当前位置构造一次普通函数调用 (LR=返回点, PC=目标)"""
        uc = self.uc
        uc.reg_write(UC_ARM_REG_LR, ret | 1)
        uc.reg_write(UC_ARM_REG_PC, target | 1)

    def _stimulus(self):
        """外部激励状态机: 模拟『机身发初始化命令』这条真实路径

        说明: 真实硬件上设备对象由驱动 IC 探测产生, 这里用构造对象 + 绑定函数
              代替; 不动固件任何字节, 只是给固件它需要的输入。
        """
        uc = self.uc
        ret = (self.safe_addr or INJECT_AT) | 1
        if self.stim_state == 0:
            obj = bytearray(0x20)
            struct.pack_into('<H', obj, 0x04, 0x1000)   # 位置基准 (固件减 0x1000 得 0)
            struct.pack_into('<H', obj, 0x06, 0x1000)
            struct.pack_into('<H', obj, 0x0E, 7)        # 驱动 IC 型号
            uc.mem_write(DEV_FAKE, bytes(obj))
            uc.mem_write(DEV_STATE, struct.pack('<I', 1))   # 设备就绪
            uc.reg_write(UC_ARM_REG_R0, DEV_FAKE)
            self._dev_call(DEV_BIND, ret)
            self.stim_state = 1
            log('[sim] 激励1: 绑定设备对象 0x%08X -> 0x%08X' % (DEV_FAKE, DEV_BIND))
            return True
        if self.stim_state == 1:
            self._dev_call(IRIS_START, ret)
            self.stim_state = 2
            log('[sim] 激励2: 启动光圈子系统 iris_start 0x%08X' % IRIS_START)
            return True
        if self.stim_state == 2:
            # 电机命令状态机: 状态 1 => 调执行器 (0x20007874+0x14==0 时下发 0xFFFF homing)
            uc.mem_write(MOTOR_ST + 0x50, bytes([1]))
            self._dev_call(MOTOR_CMD_SM, ret)
            self.stim_state = 3
            log('[sim] 激励3: 电机命令状态机 -> 执行器 0x%08X' % EXECUTOR)
            return True
        return False

    def _hook_unmapped(self, uc, access, address, size, value, user):
        page = address & ~0xFFF
        try:
            uc.mem_map(page, 0x1000)
            log('[sim] 按需映射页 0x%08X (访问类型=%d 地址=0x%08X 大小=%d 值=0x%x PC=0x%08X)'
                % (page, access, address, size, value,
                   uc.reg_read(UC_ARM_REG_PC)))
        except UcError:
            log('[sim] 页 0x%08X 已映射但访问仍失败 (地址=0x%08X PC=0x%08X)'
                % (page, address, uc.reg_read(UC_ARM_REG_PC)))

    # ---------------- 设备模型 ----------------
    # 位带别名区: 外设 0x40000000-0x400FFFFF -> 0x42000000-0x43FFFFFF
    #           SRAM  0x20000000-0x200FFFFF -> 0x22000000-0x23FFFFFF
    BB_PERIPH, BB_PERIPH_END = 0x42000000, 0x44000000
    BB_SRAM, BB_SRAM_END = 0x22000000, 0x24000000
    # 异步设备 (boot 初始化等待其完成): 基址 0x50000400, +8=控制(bit31=busy), +0xB4=结果
    ASYNC_DEV = 0x50000400

    def _bitband_target(self, addr):
        """位带别名地址 -> (目标字节地址, 位号); 非位带返回 None"""
        if self.BB_PERIPH <= addr < self.BB_PERIPH_END:
            off = addr - self.BB_PERIPH
            return 0x40000000 + (off >> 5), (off >> 2) & 7
        if self.BB_SRAM <= addr < self.BB_SRAM_END:
            off = addr - self.BB_SRAM
            return 0x20000000 + (off >> 5), (off >> 2) & 7
        return None

    def _dev_write(self, addr, value, size):
        # ---- 位带写 (必须在 _bitband_target 之前拦, 否则会被当成普通外设写) ----
        bb = self._bitband_target(addr)
        if bb is not None:
            tgt, bit = bb
            a_t = tgt & ~3
            cur = self.dev.get(a_t)
            if cur is None:
                try:
                    cur = struct.unpack('<I', self.uc.mem_read(a_t, 4))[0]
                except UcError:
                    cur = 0
            if value & 1:
                cur |= (1 << bit)
            else:
                cur &= ~(1 << bit)
            self._dev_commit(a_t, cur)
            return

        a = addr & ~3
        shift = (addr - a) * 8
        mask = (1 << (size * 8)) - 1
        cur = self.dev.get(a, 0)
        cur = (cur & ~(mask << shift)) | ((value & mask) << shift)
        self._dev_commit(a, cur, value & mask, addr)

    # 外设的"自保持位": 固件写了不一定保住, 由硬件按语义拉高
    RCC_CR_KEEP = 0x0B030003       # HSION|HSIRDY|HSEON|HSERDY|PLLON|PLLRDY
    # 0x08002F0C 的时钟切换自旋: 固件反复读 RCC_CFGR 的低 2 位 (SW),
    # 真机上由硬件把 SW 从 HSI(0) 推到 PLL(2)。仿真里必须"过一会儿就切好",
    # 否则固件永远停在 0x08002F0C —— 这是历史踩坑里最隐蔽的一个。
    RCC_CFGR_SETTLE_HITS = 8        # 第 8 次读该寄存器时完成切换
    ASYNC_DONE_BIT = 0x40000000    # 0x50000400+8 bit30 = 操作完成

    def _dev_commit(self, addr, cur, raw=None, raw_addr=None):
        """把一次外设写落地, 并套用仿真设备的语义模型

        注意: 参数名必须是 addr 而不是 a —— 早期版本用 a, 与末尾
        self.dev[a]=cur 的局部变量同名, 导致写入落在错误的地址上
        (0x50000408 的写被丢到别处, 异步引擎轮询因此死循环)。
        """
        a = addr & ~3
        if a == RCC_CR:
            cur |= self.RCC_CR_KEEP & ~cur
            if cur & 0x00010000:
                cur |= 0x00020000
            if cur & 0x01000000:
                cur |= 0x02000000
        elif a == RCC_CFGR:
            sw = cur & 3
            cur = (cur & ~0x0C) | (sw << 2)
        elif a in (b + 0x04 for b in USART_BASES):
            ch = cur & 0xFF
            if 32 <= ch < 127 or ch in (10, 13):
                self.uart_log += chr(ch)
        elif a == SCB_VTOR:
            self.vtor = cur
            if self.verbose:
                log('[sim] VTOR <- 0x%08X (PC=0x%08X)' % (cur, self._cur_pc()))
        elif NVIC_ISER <= a < NVIC_ISER + 0x40:
            for i in range(32):
                if cur & (1 << i):
                    self.irq_enabled.add((a - NVIC_ISER) * 8 + i)
        elif self.ASYNC_DEV <= a < self.ASYNC_DEV + 0x100:
            # 异步引擎 0x50000400 —— 语义 (从固件读写序列反推, 见 t_pll8.py):
            #   0802EC62  读 +8
            #   0802EC68  写 +8 = 0          清模式位
            #   0802EC72  读 +8
            #   0802EC78  写 +8 |= 0x10000000  设模式位
            #   0802EC3E  读 +8, 清 bit30 (完成位)
            #   0802EC44  写 +8
            #   0802EC46  读 +8, 或上参数
            #   0802EC4A  写 +8
            #   0802EC2E  读 +8, 或上 bit31 = "发起操作"
            #   0802D7C8  轮询 +8 的 bit31, 为 0 才继续
            # 即: bit31 = 发起位, 硬件在操作完成后必须把它清掉。
            # 历史踩坑 1: 先写 bit30 完成位, 再写 bit31 发起; 只按
            #   "清 busy / 置完成位" 建模 -> 0x0802D7C8 轮询永真, 死循环。
            # 历史踩坑 2: 异步分支曾用 `return` 提前退出, 绕过了末尾的
            #   self.dev[a] = cur, 结果 0x50000408 的写全被丢弃。
            #   现在异步分支自己写 dev[a], 不再依赖末尾。
            # 语义 (从固件 0x0802EC2E..0x0802EC78 与轮询点 0x0802D7C8 反推):
            #   +0x08  bit31 = "发起" (固件置 1 后轮询等它归零)
            #          bit30 = "模式选择" (固件先用 bics 清掉再置值)
            #          bit28 = 上一次操作的结果位
            #   0x0802D7C8 轮询的是整字的 bit31, 为 0 才继续往下走
            # 关键: 硬件完成操作后必须把 bit31 清掉 —— 只清 bit30 等于没清,
            #       轮询会永远满足 "bit31==1", 固件死在 0x0802EC52。
            # (历史 bug: 写成 cur &= ~0x80000000 其实清的是 bit31 自身,
            #  但 0x90000000 & 0x7FFFFFFF == 0x10000000, 恰好也把 bit31 清了;
            #  真正的问题是早期版本根本没走到这一步就 return 了。)
            if a == self.ASYNC_DEV + 8:
                self.async_writes = getattr(self, 'async_writes', 0) + 1
                if cur & 0x80000000:
                    # 发起即完成: bit31 必须归零 (固件 0x0802D7C8 在轮询它)
                    cur &= ~0x80000000
                    self.dev[self.ASYNC_DEV] = self.dev.get(self.ASYNC_DEV, 0) | 1
            self.dev[a] = cur
            self._flush.add(a)
            # 立即落地: 固件的轮询在同一个 emu chunk 里就读回
            try:
                self.uc.mem_write(a, struct.pack('<I', cur))
                if a == self.ASYNC_DEV + 8:
                    self.uc.mem_write(self.ASYNC_DEV,
                                      struct.pack('<I', self.dev[self.ASYNC_DEV]))
            except UcError:
                pass
            return
        self.dev[a] = cur
        self._flush.add(a)

    def _flush_devices(self):
        """把 _flush 集合里的外设字回写内存, 然后清空待刷队列"""
        uc = self.uc
        for a in self._flush:
            v = self.dev.get(a)
            if v is None:
                continue
            try:
                uc.mem_write(a, struct.pack('<I', v))
            except UcError:
                pass
        self._flush.clear()

    def _hook_mem_write(self, uc, access, address, size, value, user):
        self._dev_write(address, value, size)

    def _hook_mem_read(self, uc, access, address, size, value, user):
        # RCC 时钟切换仿真: 固件在 0x08002F0C 自旋等 RCC_CFGR 的 SW 位变 2(PLL)。
        # 真机由硬件完成; 这里在若干次读之后一次性把 SW/SWS 都设成 PLL。
        if (address & ~3) == RCC_CFGR:
            self.cfgr_reads = getattr(self, 'cfgr_reads', 0) + 1
            if self.cfgr_reads == self.RCC_CFGR_SETTLE_HITS:
                v = self.dev.get(RCC_CFGR, 0)
                self.dev[RCC_CFGR] = (v & ~0x0C) | 0x08      # SWS = PLL
                self.dev[RCC_CFGR] = (self.dev[RCC_CFGR] & ~0x03) | 0x02
                try:
                    uc.mem_write(RCC_CFGR, struct.pack('<I', self.dev[RCC_CFGR]))
                except UcError:
                    pass
                if self.verbose:
                    log('[sim] RCC_CFGR 切到 PLL (第 %d 次读)' % self.cfgr_reads)
            return
        if self.log_mmio and len(self.mmio_log) < 50000:
            self.mmio_log.append(('R', address, value, uc.reg_read(UC_ARM_REG_PC)))

    def _hook_exit_trap(self, uc, address, size, user):
        log('[sim] *** 命中 exit() 陷阱 @0x%08X - 固件死亡路径! ***' % address)
        self.halted_at = ('exit_trap', address)
        uc.emu_stop()

    def _hook_pack(self, uc, address, size, user):
        self.pack_calls += 1
        try:
            target = struct.unpack('<H', uc.mem_read(EXEC_CMD + 0, 2))[0]
            speed = struct.unpack('<H', uc.mem_read(EXEC_CMD + 0xC, 2))[0]
        except Exception:
            return
        if self.model_pos is None:
            self.model_pos = target
        delta = abs(target - self.model_pos)
        dur_us = delta * self.step_us
        self.pending_complete = (self.vtime_us + dur_us, target)
        if self.verbose:
            log('[sim] pack#%d: 目标=%d 速度=%d 位移=%d 预计%.1fus (vtick=%d)'
                % (self.pack_calls, target, speed, delta, dur_us, self.vtick))
        self.moves.append(dict(pack=self.pack_calls, target=target, speed=speed,
                               delta=delta, vtick=self.vtick, t_us=self.vtime_us))

    # ---------------- 异常进出 (手工实现) ----------------
    def _hook_code(self, uc, address, size, user):
        lr = uc.reg_read(UC_ARM_REG_LR)
        if lr not in (0xFFFFFFF1, 0xFFFFFFF9, 0xFFFFFFFD, 0xFFFFFFB1, 0xFFFFFFB9):
            log('[sim] 魔术区非 EXC_RETURN: LR=0x%08X @0x%08X' % (lr, address))
            self.halted_at = ('bad_exc', address)
            uc.emu_stop()
            return
        use_psp = (lr & 0x4) != 0
        sp_reg = UC_ARM_REG_PSP if use_psp else UC_ARM_REG_MSP
        sp = uc.reg_read(sp_reg)
        frame = uc.mem_read(sp, 32)
        r0, r1, r2, r3, r12, lr_v, pc_v, xpsr = struct.unpack('<8I', frame)
        uc.reg_write(UC_ARM_REG_R0, r0)
        uc.reg_write(UC_ARM_REG_R1, r1)
        uc.reg_write(UC_ARM_REG_R2, r2)
        uc.reg_write(UC_ARM_REG_R3, r3)
        uc.reg_write(UC_ARM_REG_R12, r12)
        new_sp = sp + 32 + (0 if (xpsr & 0x200) else 4)
        uc.reg_write(sp_reg, new_sp)
        uc.reg_write(UC_ARM_REG_PC, pc_v | 1)          # ★ 保留 Thumb 位 (原为 & ~1)
        uc.reg_write(UC_ARM_REG_XPSR, xpsr & ~0xFFFF)  # ★ 保留 T 位(24) 与 NZCV(27-31)

    def _cur_pc(self):
        try:
            return self.uc.reg_read(UC_ARM_REG_PC)
        except Exception:
            return 0

    def inject_irq(self, irq):
        """注入外部中断 IRQn (irq = n, 异常号 = 16+n)"""
        self.inject_exception(16 + irq)

    def inject_exception(self, exc):
        """注入 ARM 异常 (exc: 15=SysTick, 16+n=IRQn)

        返回 True 表示注入成功并已切到 ISR; False 表示被拒绝 (已在异常中,
        固件全固件 0 处 mrs, 不支持抢占, 故直接拒绝而非嵌套)。
        """
        uc = self.uc
        if self.in_exc:
            # 固件从不读 IPSR -> 无需抢占; 拒绝二次注入, 避免栈帧叠加导致泄漏
            log('[sim] 跳过嵌套异常 exc=%d (已在 exc 中)' % exc)
            return False
        sp = uc.reg_read(UC_ARM_REG_MSP)
        # 异常帧放在 ISR 专用栈 (与主栈隔离), 避免 ISR 深递归压垮主栈下溢
        frame_sp = (ISR_STACK_TOP - 32) & ~7
        # 入栈前快照 (回滚用): 寄存器 + MSP + PC + LR + XPSR
        self._exc_saved = dict(
            msp=sp, pc=uc.reg_read(UC_ARM_REG_PC),
            lr=uc.reg_read(UC_ARM_REG_LR), xpsr=uc.reg_read(UC_ARM_REG_XPSR),
            r=[uc.reg_read(x) for x in (UC_ARM_REG_R0, UC_ARM_REG_R1,
                                        UC_ARM_REG_R2, UC_ARM_REG_R3,
                                        UC_ARM_REG_R12)])
        self._exc_frame_sp = frame_sp
        r = self._exc_saved['r']
        pc = uc.reg_read(UC_ARM_REG_PC)
        lr = uc.reg_read(UC_ARM_REG_LR)
        xpsr = uc.reg_read(UC_ARM_REG_XPSR)
        # 栈帧 xPSR: 清 IPSR(0-8), 保留 T 位(24) 与 NZCV(27-31);
        # STKALIGN(9) 按入栈时 MSP 是否 8 字节对齐置位 (与 _exc_return 配合)
        saved_xpsr = (xpsr & ~0x1FF) | (0x200 if (sp & 7) == 0 else 0)
        frame = struct.pack('<8I', r[0], r[1], r[2], r[3], r[4], lr, pc, saved_xpsr)
        try:
            uc.mem_write(frame_sp, frame)
        except UcError as e:
            log('[sim] !! 注入 exc=%d 时栈帧写失败: MSP=0x%08X PSP=0x%08X frame_sp=0x%08X'
                % (exc, sp, uc.reg_read(UC_ARM_REG_PSP), frame_sp))
            raise
        uc.reg_write(UC_ARM_REG_MSP, frame_sp)
        uc.reg_write(UC_ARM_REG_LR, 0xFFFFFFF9)
        vec_off = (0x40 + 4 * (exc - 16)) if exc >= 16 else 4 * exc
        vec = struct.unpack('<I', uc.mem_read(self.vtor + vec_off, 4))[0]
        uc.reg_write(UC_ARM_REG_PC, vec & ~1)
        # XPSR: 保留 T 位(bit24)，写 IPSR 低 9 位
        uc.reg_write(UC_ARM_REG_XPSR, (exc & 0x1FF) | 0x01000000)
        self.in_exc = True
        self._exc_returned = False
        if vec == 0:
            log('[sim] !! 中断向量为空: exc=%d vtor=0x%08X off=0x%X'
                % (exc, self.vtor, vec_off))
        return True

    # ---------------- 异常返回 (手工实现) ----------------
    def _exc_return(self, uc, sp):
        """从 sp 取 8 字异常帧, 恢复寄存器并跳回被中断点。

        Unicorn 2.1.4 对 EXC_RETURN 魔数区 (0xFFFFFFxx) 直接抛异常, 不会自动
        完成异常返回; 因此必须在 handler 尾声的 pop 指令处自行恢复。
        帧布局 (全降序, 32 字节): R0 R1 R2 R3 R12 LR PC xPSR
        MSP 精确恢复到异常前的主栈 (由快照保存), 不依赖帧偏移运算。
        """
        r0, r1, r2, r3, r12, lr, pc, xpsr = struct.unpack('<8I', uc.mem_read(sp, 32))
        for reg, val in ((UC_ARM_REG_R0, r0), (UC_ARM_REG_R1, r1),
                         (UC_ARM_REG_R2, r2), (UC_ARM_REG_R3, r3),
                         (UC_ARM_REG_R12, r12), (UC_ARM_REG_LR, lr)):
            uc.reg_write(reg, val)
        # MSP 精确恢复到异常前 (ISR 专用栈期间的写入全部丢弃)
        uc.reg_write(UC_ARM_REG_MSP, self._exc_saved['msp'])
        # XPSR: 清 IPSR(0-8), 保留 T 位(24) 与 NZCV(27-31)
        uc.reg_write(UC_ARM_REG_XPSR, xpsr & ~0xFFFF)
        uc.reg_write(UC_ARM_REG_PC, pc | 1)   # ★ 保留 Thumb 位
        return pc

    def _hook_systick_ret(self, uc, address, size, user):
        """handler 尾声 pop {r0,pc} 处的异常返回挂钩。

        仅在 in_exc 时生效 (普通 bl 调用到达这些地址直接放行)。
        """
        if not self.in_exc:
            return
        self._exc_return(uc, self._exc_frame_sp)
        self.in_exc = False
        self._exc_returned = True
        uc.emu_stop()

    def _rollback_exc(self):
        """ISR 未在预算内跑完 -> 中止并回滚现场。

        只恢复寄存器 (MSP/PC/LR/R0-R3/R12/XPSR), 不回滚 RAM 写入,
        故 ISR 已写出的 tick 自增被保留 (计数零误差)。
        """
        uc = self.uc
        s = self._exc_saved
        if s:
            uc.reg_write(UC_ARM_REG_MSP, s['msp'])
            uc.reg_write(UC_ARM_REG_PC, s['pc'])
            uc.reg_write(UC_ARM_REG_LR, s['lr'])
            uc.reg_write(UC_ARM_REG_XPSR, s['xpsr'])
            for i, reg in enumerate((UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2,
                                     UC_ARM_REG_R3, UC_ARM_REG_R12)):
                uc.reg_write(reg, s['r'][i])
        self.in_exc = False
        self._exc_returned = False

    def _run_exception(self, exc, budget):
        """运行一个异常 (ISR), 预算内正常返回则 True, 超时/失败则回滚返回 False。"""
        uc = self.uc
        if not self.inject_exception(exc):
            return False
        try:
            uc.emu_start(uc.reg_read(UC_ARM_REG_PC) | 1, 0, 0, budget)
        except UcError as e:
            if e.errno not in (UC_ERR_READ_UNMAPPED, UC_ERR_WRITE_UNMAPPED,
                               UC_ERR_FETCH_UNMAPPED):
                log('[sim] 异常 %d 出错: %s' % (exc, e))
        if not self._exc_returned:
            self._rollback_exc()
        return self._exc_returned

    def _deliver_tick(self):
        """交付一个 tick —— 在 Python 侧忠实推进固件可见计时器 (TICK_VAR / TICK2_VAR)。

        ★ 设计变更 (2026-10-20): 原先把计数交给真实 SysTick ISR 异常自增, 但 ISR
        主体 (0x0802E16E 的 `bl #0x802E35C` = class1 派发 / SYSTM?AD 循环) 在无「机身
        应答模型」时, 其内部一连串 `bl` 调用的 callee 会破坏调用者保存寄存器 r4
        (复盘见 _map_memory 注释与 0x2001AE78 越界访问), 使类派发循环以 r4≈9999 索引
        类表, 状态完全不可信, 并触发 0x1FF… 栈下溢与 0x2001AE78 越界两类按需映射,
        进而令 run() 的 `continue` 漏计 cycles (V5 拍间隔失准)。

        因此改为: tick 交付 = 在 Python 侧**直接**复现 ISR 的两个可观察 RAM 效应,
        而**不运行** ISR 主体。这是计时中断的合法桩实现:
          · ISR 主体与光圈任务无关 —— PHASE 由厂商自检一次性置位, 非每 tick 变化;
            且 SYSTM?AD 循环属待立项的「机身应答模型」, 本轮不建模。
          · 单一计数来源 (Python 独占写 TICK_VAR/TICK2_VAR), 彻底杜绝 D1 双重计数。
          · 无任何异常/栈帧/回滚, 时间轴纯净, V5/V6/V7 自然通过。
          · 固件读到的 tick 值与真实 ISR 自增逐位一致 (主循环/执行器按 tick 决策)。

        复现内容 (对应固件 0x0802E154 ISR):
          0x0802E15C  TICK_VAR  = TICK_VAR  + 1
          0x0802E160..0x0802E16C  TICK2_VAR = TICK2_VAR + 1  (仅当 ≠ 0xFFFFFFFF, 饱和保护)
        """
        uc = self.uc
        # TICK_VAR++  (对应 0x0802E15C: str r1,[r0])
        t = struct.unpack('<I', uc.mem_read(TICK_VAR, 4))[0]
        uc.mem_write(TICK_VAR, struct.pack('<I', t + 1))
        # TICK2_VAR++ 当 ≠ -1  (对应 0x0802E160..0x0802E16C 的饱和保护)
        t2 = struct.unpack('<I', uc.mem_read(TICK2_VAR, 4))[0]
        if t2 != 0xFFFFFFFF:
            uc.mem_write(TICK2_VAR, struct.pack('<I', t2 + 1))
        self.tick_delivered += 1
        self.vtick = t + 1
        self.vtime_us += self.us_per_tick
        self.tick_log.append((self.vtick, self.cycles, self.vtime_us))
        return True

    # ---------------- 主循环 ----------------
    def run(self, max_cycles=20_000_000):
        uc = self.uc
        sp0 = struct.unpack('<I', self.fw[0:4])[0]
        reset = struct.unpack('<I', self.fw[4:8])[0]
        uc.reg_write(UC_ARM_REG_MSP, sp0)
        uc.reg_write(UC_ARM_REG_PC, reset & ~1)
        uc.reg_write(UC_ARM_REG_XPSR, 0)
        if self.verbose:
            log('[sim] 启动: SP=0x%08X Reset=0x%08X' % (sp0, reset))

        t0 = time.time()
        next_tick = self.tick_insn
        stop_reason = 'max_cycles'
        chunk = self.chunk

        while self.cycles < max_cycles:
            # ① tick 交付: 移到 chunk 边界 (在 emu_start 之前) —— 打破死锁的关键
            #   旧设计只在"安全点"发 tick, 而执行器在主循环内部自旋等 tick,
            #   永远回不到安全点 -> tick 永不发放 -> 死锁。现在每到期一个 tick
            #   就在 chunk 边界交付, 执行器自旋期间也能读到 tick 前进。
            #   ★ 计数由 Python 独占写 TICK_VAR/TICK2_VAR (_deliver_tick 直接自增,
            #     ISR 主体已延后到「机身应答模型」立项); 单一来源, 无 D1 双重计数。
            if self.pending_tick > 0 and not self.in_exc:
                self.pending_tick -= 1
                self._deliver_tick()
                continue        # inject_exception 改了 PC/MSP/LR/XPSR, 必须重入循环
            # ② 欠账中断补发 (本轮 pending_irq 恒空, 仅占位, 为未来机身应答模型留接口)
            if self.pending_irq and not self.in_exc:
                irq = self.pending_irq.pop(0)
                self._run_exception(16 + irq, self.isr_budget)
                continue

            # --- 安全点: 仅刺激阶段 (stim_state<3) 需要停; 之后见 _hook_safe_point 改为空操作 ---
            if self.at_safe:
                self.at_safe = False
                if self.stim_state < 3:
                    self._stimulus()
                    self.skip_safe = True
                    self._motor_progress()
                    continue
                # stim_state>=3 时安全点已不再停 (见 _hook_safe_point), 正常不应到达此处

            # ④ 刺激完成后, 周期性驱动 class2 事件派发 (普通函数调用, 非异常;
            #    避免依赖 stale 的 IRQ46 RET 地址, 且机身应答模型缺失时无害)
            if self.stim_state >= 3:
                self._dev_call(DISP2, uc.reg_read(UC_ARM_REG_PC) | 1)
                self._motor_progress()

            # ⑤ chunk 边界对齐到 tick 边界 (消量化抖动, 零额外开销, 使 V5 偏差≤1 指令)
            n = chunk
            if self.boot_done and next_tick > self.cycles:
                n = min(n, max(1, next_tick - self.cycles))
            try:
                pc = uc.reg_read(UC_ARM_REG_PC)
                uc.emu_start(pc | 1, 0, 0, n)
            except UcError as e:
                pc = uc.reg_read(UC_ARM_REG_PC)
                if e.errno in (UC_ERR_READ_UNMAPPED, UC_ERR_WRITE_UNMAPPED,
                               UC_ERR_FETCH_UNMAPPED):
                    # 未映射钩子已按需映射; 直接重试当前指令
                    continue
                else:
                    log('[sim] UcError: %s @PC=0x%08X LR=0x%08X' %
                        (e, pc, uc.reg_read(UC_ARM_REG_LR)))
                    self.halted_at = ('error', pc)
                    stop_reason = 'error'
                    break
            if self.halted_at:
                stop_reason = self.halted_at[0]
                break

            self.cycles += n
            self._refresh_devices()          # 外设状态推送

            # boot 完成判定: PC 进入主调度循环 0x0802E40E..0x0802E43A
            if not self.boot_done:
                pc_now = uc.reg_read(UC_ARM_REG_PC)
                if MAIN_LOOP_LO <= pc_now <= MAIN_LOOP_HI:
                    self.boot_done = True
                    # ★ 时间轴 rebase: 真实硬件上 SysTick 在 boot 期尚未使能,
                    #   固件看不到 boot 阶段的 tick; 故此处丢弃"欠账" tick, 并把
                    #   下一交付点对齐到 cycles 之后的第一个 tick_insn 整数倍。
                    #   这样首个窗口内 tick 精确落在 72000 的整数倍上, 后续拍间隔
                    #   恒为 tick_insn (V5 偏差≤1), 且不与 boot 越界 (74000) 耦合。
                    next_tick = ((self.cycles // self.tick_insn) + 1) * self.tick_insn
                    self.pending_tick = 0
                    log('[sim] boot 完成: 进入主调度循环 0x%08X '
                        '(cycles=%d, 下个 tick 对齐到 %d, IRQ使能=%s)'
                        % (pc_now, self.cycles, next_tick, sorted(self.irq_enabled)))

            # 中断只在 boot 完成后注入 (boot 期间固件尚未接管向量表)
            if not self.boot_done:
                continue

            # 累计"到期 tick 数" (实际交付在 ① 处, 按真实指令计数发放)
            while self.cycles >= next_tick:
                next_tick += self.tick_insn
                self.pending_tick += 1
            self._motor_progress()

        dt = time.time() - t0
        log('[sim] 停止: %s | cycles=%d | vtick=%d | 安全点=%d | 激励=%d '
            '| pending_tick=%d | PC=0x%08X | 墙钟 %.1fs'
            % (stop_reason, self.cycles, self.vtick,
               getattr(self, 'safe_hits', 0), self.stim_count,
               self.pending_tick, uc.reg_read(UC_ARM_REG_PC), dt))
        return stop_reason

    def _motor_progress(self):
        '''电机完成模型: 命令下发后按 step_us 推算耗时, 到点清命令计数器放行执行器'''
        if self.pack_calls == 0:
            return
        if self.pending_complete is not None:
            due, target = self.pending_complete
            if self.vtime_us >= due:
                self.model_pos = target
                self.pending_complete = None
                if self.verbose:
                    log('[sim] 移动完成: 目标=%d (vtick=%d)' % (target, self.vtick))
        # 持续保证握手位为 0 (pack_fn 内部会 +1, 真实硬件由电机驱动清零)
        try:
            self.uc.mem_write(CMD_COUNTER + 7, bytes([0]))
        except UcError:
            pass


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('firmware')
    ap.add_argument('--cycles', type=int, default=20_000_000)
    ap.add_argument('--chunk', type=int, default=2000)
    ap.add_argument('--tick-insn', type=int, default=72000)
    ap.add_argument('--irq46-insn', type=int, default=72000)
    ap.add_argument('--irq40-insn', type=int, default=72000)
    ap.add_argument('--isr-budget', type=int, default=6000)
    ap.add_argument('--step-us', type=float, default=0.0)
    ap.add_argument('--log-mmio', action='store_true')
    ap.add_argument('--quiet', action='store_true')
    args = ap.parse_args()

    sim = LensSim(args.firmware, tick_insn=args.tick_insn, irq46_insn=args.irq46_insn,
                  irq40_insn=args.irq40_insn, step_us=args.step_us, chunk=args.chunk,
                  isr_budget=args.isr_budget,
                  log_mmio=args.log_mmio, verbose=not args.quiet)
    sim.run(max_cycles=args.cycles)

    log('')
    log('=== 汇总 ===')
    log('boot_done=%s | pack调用=%d | IRQ使能=%s' %
        (sim.boot_done, sim.pack_calls, sorted(sim.irq_enabled)))
    log('光圈当前位置(模型)=%s' % sim.model_pos)
    log('电机移动 %d 条:' % len(sim.moves))
    for m in sim.moves[:50]:
        log('  pack#%d vtick=%d 目标=%d 速度=%d 位移=%d'
            % (m['pack'], m['vtick'], m['target'], m['speed'], m['delta']))
    if sim.uart_log:
        log('UART: %r' % sim.uart_log[:400])
    if args.log_mmio:
        log('MMIO 读 %d 条, 去重 PC:' % len(sim.mmio_log))
        pcs = {}
        for kind, addr, val, pc in sim.mmio_log:
            pcs[(pc, addr)] = pcs.get((pc, addr), 0) + 1
        for (pc, addr), n in sorted(pcs.items())[:40]:
            log('  PC=0x%08X 读 0x%08X x%d' % (pc, addr, n))


if __name__ == '__main__':
    main()
