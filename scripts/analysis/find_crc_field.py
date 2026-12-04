#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""找镜头固件校验字段: 1)固件头结构 2)固件尾结构 3)全局CRC搜索 4)固件长度引用 5)可能的校验区"""
import os, struct, zlib, binascii
HERE = os.path.dirname(os.path.abspath(__file__))
b = open(os.path.join(HERE,"F051_24mm_固件明文镜像_STM32.bin"),"rb").read()
L = len(b)
print(f"固件大小 {L} = 0x{L:X}")

# 1) 中断向量表之后 0x1FC-0x480
print("\n=== 0x1FC-0x480 (中断向量表后) ===")
for off in range(0x1FC, 0x480, 16):
    row=b[off:off+16]
    asc=''.join(chr(x) if 32<=x<127 else '.' for x in row)
    print(f"  0x{off:04X}: {' '.join(f'{x:02X}' for x in row)}  {asc}")

# 2) 固件尾结构 END PROGRAM 之前
print("\n=== 固件尾 0x5F600-0x5F800 ===")
for off in range(0x5F600, L, 16):
    row=b[off:off+16]
    asc=''.join(chr(x) if 32<=x<127 else '.' for x in row)
    print(f"  0x{off:04X}: {' '.join(f'{x:02X}' for x in row)}  {asc}")

# 3) 全局CRC32搜索: 固件里是否有等于某段CRC的值
print("\n=== CRC搜索 ===")
crc_full = zlib.crc32(b)&0xFFFFFFFF
print(f"全固件CRC32 = 0x{crc_full:08X}")
# 常见: crc覆盖除最后4/8字节外的部分
for skip in (0,4,8,12,16):
    crc=zlib.crc32(b[:-skip] if skip else b)&0xFFFFFFFF
    # 搜索小端/大端存储
    for endian,name in [('<',"LE"),('>',"BE")]:
        vb=struct.pack(endian+'I',crc)
        pos=b.find(vb)
        if pos>=0: print(f"  CRC(跳过尾{skip}) 0x{crc:08X} {name} 出现在 0x{pos:X}")
# 搜索固件长度
for name,val in [("len",L),("lenBE",L)]:
    vb=struct.pack('<I',L)
    pos=b.find(vb)
    print(f" 固件长度0x{L:X} LE 出现: {hex(pos) if pos>=0 else '无'}")

# 4) 常见固件信息区: 前0x400是否有非零信息
print("\n=== 前0x400 非零字节概览 ===")
nonzero=[i for i in range(0x400) if b[i]!=0]
print(f"  前0x400共{len(nonzero)}个非零字节, 分布在:")
last=None; start=None
for i in nonzero:
    if last is None: start=i
    elif i-last>8:
        print(f"    0x{start:04X}-0x{last:04X}")
        start=i
    last=i
if start is not None: print(f"    0x{start:04X}-0x{last:04X}")
EOF_PRINT=None
