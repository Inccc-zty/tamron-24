#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""反汇编 F051 光圈控制模块 VA 0x0803B2B4-0x0803BB20"""
import os, re
import capstone

FW = os.path.join(os.path.dirname(os.path.abspath(__file__)), "F051_24mm_固件明文镜像_STM32.bin")
acc = open(FW, "rb").read()
BASE = 0x08000000

start_va = 0x0803B2B4
end_va   = 0x0803BB20
start_off = start_va - BASE
end_off   = end_va - BASE

md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB)
md.detail = True

# STM32 外设基址注释表
PERIPH = {
    0x40000000: "TIM2", 0x40000400: "TIM3", 0x40000800: "TIM4", 0x40000C00: "TIM5",
    0x40001000: "TIM6", 0x40001400: "TIM7", 0x40002800: "TIM8",
    0x40010000: "GPIOA", 0x40010400: "GPIOB", 0x40010800: "GPIOC", 0x40010C00: "GPIOD",
    0x40011000: "GPIOE", 0x40012000: "ADC1", 0x40012400: "ADC2",
    0x40013000: "DAC", 0x40020000: "DMA1", 0x40020400: "DMA2",
    0x40022000: "FLASH", 0x40021000: "RCC",
    0x40004000: "SPI1", 0x40003800: "SPI2", 0x40013000: "I2C1", 0x40005800: "I2C2",
    0x40006800: "USART1", 0x40004400: "USART2", 0x40004800: "USART3",
    0xE000E000: "SCB/SysTick/NVIC",
}

def annotate_imm(imm):
    for base, name in PERIPH.items():
        if (imm & 0xFFFFF000) == (base & 0xFFFFF000):
            reg = imm - base
            regname = ""
            # 常用寄存器偏移
            regmap = {0x00:"CR1",0x04:"CR2",0x08:"SMCR",0x0C:"DIER",0x10:"SR",0x14:"EGR",
                      0x18:"CCMR1",0x1C:"CCMR2",0x20:"CCER",0x24:"CNT",0x28:"PSC",
                      0x2C:"ARR",0x30:"RCR",0x34:"CCR1",0x38:"CCR2",0x3C:"CCR3",0x40:"CCR4",
                      0x00:"MODER",0x04:"OTYPER",0x08:"OSPEEDR",0x0C:"PUPDR",0x10:"IDR",
                      0x14:"ODR",0x18:"BSRR",0x1C:"LCKR",0x20:"AFRL",0x24:"AFRH",
                      0x08:"DR",0x0C:"SR",0x10:"CR1",0x14:"CR2",0x18:"SMPR1",0x1C:"SMPR2"}
            regname = regmap.get(reg, "")
            return f"{name}+0x{reg:X}{('('+regname+')') if regname else ''}"
    return None

print(f"=== 反汇编 0x{start_va:08X}-0x{end_va:08X} (Thumb) ===")
lines = []
for ins in md.disasm(acc[start_off:end_off], start_va):
    line = f"0x{ins.address:08X}  {ins.mnemonic:8s} {ins.op_str}"
    # 尝试标注立即数外设
    if ins.mnemonic in ('ldr','str','mov','movw','movt','ldrh','strh','ldrb','strb','ldr.w','str.w'):
        for imm_str in re.findall(r'0x[0-9a-fA-F]+', ins.op_str):
            try:
                imm = int(imm_str, 16)
            except: continue
            ann = annotate_imm(imm)
            if ann:
                line += f"   ; {ann}"
                break
    lines.append(line)

# 找函数边界启发式（PUSH {..., lr} 或 子程序入口被 bl 引用）
print("\n".join(lines))
EOF_PRINT = None
