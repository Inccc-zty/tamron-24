#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""F051 24mm 固件结构分析 - 定位光圈控制模块"""
import re, struct, sys, os

FW = os.path.join(os.path.dirname(os.path.abspath(__file__)), "F051_24mm_固件明文镜像_STM32.bin")
acc = open(FW, "rb").read()
print(f"固件大小: {len(acc)} bytes (0x{len(acc):X})")

# ============ 1. 向量表 ============
print("\n=== 向量表 (Cortex-M) ===")
vec = []
for i in range(0, 0x40, 4):
    v = struct.unpack_from("<I", acc, i)[0]
    vec.append(v)
print(f"SP=0x{vec[0]:08X}  Reset=0x{vec[1]:08X}")
names = ["NMI","HardFault","MemManage","BusFault","UsageFault","Reserved6","Reserved7","Reserved8","Reserved9","SVCall","ReservedB","ReservedC","PendSV","SysTick"]
for i in range(2, 16):
    tag = names[i-2] if i-2 < len(names) else f"V{i}"
    if vec[i] != 0:
        print(f"  {tag:10s} = 0x{vec[i]:08X}")

# ============ 2. ASCII 字符串 ============
ascii_strs = [(m.start(), m.group()) for m in re.finditer(rb'[\x20-\x7e]{4,}', acc)]
print(f"\nASCII 字符串总数: {len(ascii_strs)}")

# ============ 3. 关键词搜索（光圈/对焦/马达） ============
keywords = {
    "光圈": [b'apert', b'iris', b'blade', b'fstop', b'f_stop', b'av_', b'avmode', b'\xaf\x00\x00'],
    "马达/驱动": [b'motor', b'stepper', b'vcm', b'driver', b'drv', b'pwm', b'servo', b'actuat'],
    "对焦": [b'focus', b'focal', b'af_', b'autofoc'],
    "协议/总线": [b'i2c', b'spi', b'uart', b'usart', b'can_', b'smbus', b'i2c0', b'i2c1'],
    "ADC/反馈": [b'adc', b'encod', b'hall', b'position', b'photo', b'opto'],
    "定时器": [b'timer', b'tim1', b'tim2', b'tim3', b'tim4', b'tim6', b'tim7', b'tim8', b'ccr', b'capture'],
    "校准/初始化": [b'calib', b'init', b'home', b'reset', b'default', b'power', b'table', b'lookup'],
    "命令/接口": [b'command', b'cmd', b'msg', b'reply', b'packet', b'frame', b'req', b'ack'],
}
for label, kws in keywords.items():
    found = {}
    for k in kws:
        for off, s in ascii_strs:
            if k in s.lower():
                found.setdefault(k.decode(), []).append((off, s[:60]))
    if found:
        print(f"\n[{label}]")
        for k, hits in found.items():
            print(f"  '{k}': {len(hits)} 处  {hits[:5]}")

# ============ 4. UTF-16LE 字符串（日/英提示） ============
u16 = re.findall(rb'(?:[\x20-\x7e]\x00){4,}', acc)
print(f"\nUTF-16 字符串: {len(u16)}")
for off_match in list(re.finditer(rb'(?:[\x20-\x7e]\x00){4,}', acc))[:20]:
    s = off_match.group().decode('utf-16-le', errors='replace')
    print(f"  0x{off_match.start():06X}: {s[:60]}")

# ============ 5. 高熵区 / 表区定位 ============
def entropy(b):
    from collections import Counter
    c = Counter(b)
    return -sum((f/len(b))*__import__('math').log2(f/len(b)) for f in c.values())

print("\n=== 每 4KB 块熵分布（找数据表/校准区 vs 代码区） ===")
low = []
for off in range(0, len(acc), 0x1000):
    e = entropy(acc[off:off+0x1000])
    if e < 5.5:
        low.append((off, round(e,2)))
if low:
    # 合并连续低熵区
    merged = []
    for off, e in low:
        if merged and off == merged[-1][0] + merged[-1][2]*0x1000:
            merged[-1] = (merged[-1][0], merged[-1][1] + e, merged[-1][2]+1)
        else:
            merged.append((off, e, 1))
    for start, _, cnt in merged:
        print(f"  低熵区 0x{start:06X}-0x{start+cnt*0x1000:06X} ({cnt}KB)")

# ============ 6. 反汇编（capstone） ============
try:
    import capstone
    print("\n=== capstone 反汇编尝试（Thumb, 基址0x08000000） ===")
    # 从 Reset handler 开始，反汇编一段看是否是有效代码
    base = 0x08000000
    reset = vec[1]
    code_off = reset - base
    md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB)
    md.detail = False
    insns = list(md.disasm(acc[code_off:code_off+128], reset))
    print(f"Reset handler @0x{reset:08X} 前16条:")
    for i in insns[:16]:
        print(f"  {i.address:08X}: {i.mnemonic} {i.op_str}")
except ImportError:
    print("\n[capstone 未安装，跳过反汇编]")
EOF_PRINT = None
