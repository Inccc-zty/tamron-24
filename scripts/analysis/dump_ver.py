#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""精确 dump F051 固件 @0x02DD70-0x02DE80 原始字节"""
import os
HERE = os.path.dirname(os.path.abspath(__file__))
FW = os.path.join(HERE, "F051_24mm_固件明文镜像_STM32.bin")
data = open(FW, "rb").read()

start = 0x02DD70
end = 0x02DE90
print("偏移         十六进制                                              ASCII")
for off in range(start, end, 16):
    chunk = data[off:off+16]
    hexs = " ".join(f"{b:02X}" for b in chunk)
    asc = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
    print(f"0x{off:06X}  {hexs:<48}  {asc}")

# 明确标注版本常量候选
print("\n=== 候选版本常量解读 ===")
for off in [0x02DD88, 0x02DD8B, 0x02DD8F, 0x02DD93]:
    b4 = data[off:off+4]
    le = int.from_bytes(b4, "little")
    be = int.from_bytes(b4, "big")
    print(f"@0x{off:06X}: {b4.hex()}  LE={le:#010x}  BE={be:#010x}")
EOF_PRINT=None
