#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""检查: 1)FDAT明文尾部是否有校验 2)固件内容是否有隐藏CRC/校验 3)FDAT整体CRC"""
import os, struct, zlib
import io as _io, tarfile
HERE = os.path.dirname(os.path.abspath(__file__))

plain = open(os.path.join(HERE,"F051_明文FDAT_UDTRFIRM.bin"),"rb").read()
print(f"FDAT明文 {len(plain)} = 0x{len(plain):X}")
print("\n=== FDAT明文 尾部 0x10 字节 ===")
print(f"  {' '.join(f'{x:02X}' for x in plain[-0x10:])}")

# FDAT整体CRC vs 尾部
print("\n=== FDAT 整体CRC检查 ===")
crc = zlib.crc32(plain)&0xFFFFFFFF
print(f"  FDAT整体CRC32 = 0x{crc:08X}")
# 尾部4字节是否=CRC
for endian,name in [('<','LE'),('>','BE')]:
    tail = struct.unpack(endian+'I', plain[-4:])[0]
    print(f"  尾部4字节({name}) = 0x{tail:08X}  {'=CRC!' if tail==crc else ''}")

# 固件内容CRC
fw = open(os.path.join(HERE,"F051_24mm_固件明文镜像_STM32.bin"),"rb").read()
print(f"\n=== 固件内容({len(fw)}=0x{len(fw):X}) CRC检查 ===")
for name,data in [("全固件",fw),("除尾4",fw[:-4]),("除尾8",fw[:-8]),("除尾16",fw[:-16]),("除尾0x110",fw[:-0x110])]:
    c=zlib.crc32(data)&0xFFFFFFFF
    print(f"  {name}: CRC32=0x{c:08X}")
# 固件尾部是否有CRC
for endian,name in [('<','LE'),('>','BE')]:
    if len(fw)>=4:
        tail=struct.unpack(endian+'I',fw[-4:])[0]
        print(f"  固件尾4字节({name}) = 0x{tail:08X}")

# 常见: 固件头offset 12起 有版本+CRC(仿FDAT)
print("\n=== 固件头 12字节后 结构检查(是否仿FDAT头) ===")
hdr=struct.unpack_from('<8sI4s', fw, 0)
print(f"  [0:8]={hdr[0]!r} [8:12]={hdr[1]:08X} [12:16]={hdr[2]!r}")

# 搜索固件里所有可能=某段CRC32的值 (小端/大端)
print("\n=== 搜索固件内是否有=固件内容CRC32的值 ===")
sizes_to_try = [len(fw), len(fw)-4, len(fw)-8, len(fw)-16, 0x5F000, 0x5F000-4, 0x5E000, 0x60000]
# 常见起始偏移
for skip_tail in (0,4,8,16,0x110):
    data = fw[:-skip_tail] if skip_tail else fw
    for start in (0,12,0x100,0x200,0x400):
        d=data[start:]
        c=zlib.crc32(d)&0xFFFFFFFF
        for endian,name in [('<','LE'),('>','BE')]:
            vb=struct.pack(endian+'I',c)
            pos=fw.find(vb)
            if pos>=0 and pos!=start:
                print(f"  固件[{start:04X}:] CRC32=0x{c:08X} 出现在固件0x{pos:X} ({name})")
EOF_PRINT=None
