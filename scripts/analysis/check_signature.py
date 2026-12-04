#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""检查固件里的签名/CRC/校验结构"""
import struct

fw = open(r"PROJECT_ROOT/F051_24mm_固件明文镜像_STM32.bin","rb").read()
print(f"固件大小: {len(fw)}B (0x{len(fw):X})")
print(f"STM32F303 Flash: 256KB=0x40000 或 512KB=0x80000")

# 1. 开头中断向量表
print(f"\n=== 中断向量表 (开头 32B) ===")
for i in range(0, 32, 4):
    val = struct.unpack_from("<I", fw, i)[0]
    print(f"  @0x{i:04X}: 0x{val:08X}")

# 2. 固件末尾 256B — STM32 CRC 表/签名通常在末尾
print(f"\n=== 末尾 256B ===")
tail = fw[-256:]
for i in range(0, 256, 16):
    off = len(fw) - 256 + i
    h = ' '.join(f'{b:02x}' for b in tail[i:i+16])
    print(f"  @0x{off:06X}: {h}")

# 3. 搜索常见签名标记
for sig, name in [(b"DA", "Data signature"), (b"SIG", "Signature"),
                   (b"RSA", "RSA"), (b"\x30\x82", "ASN.1 SEQUENCE")]:
    idx = 0
    locs = []
    while True:
        i = fw.find(sig, idx)
        if i < 0: break
        locs.append(i)
        idx = i+1
        if len(locs) > 5: break
    if locs:
        print(f"\n{name} @: {[hex(x) for x in locs[:5]]}")

# 4. 计算固件 CRC32, 看末尾有没有存这个值
import zlib
# 尝试不同范围
for end in [len(fw), len(fw)-4, len(fw)-8, len(fw)-16]:
    crc = zlib.crc32(fw[:end]) & 0xFFFFFFFF
    print(f"CRC32(fw[:0x{end:X}]) = 0x{crc:08X}")
    # 看末尾4字节是不是这个值
    tail4 = struct.unpack_from("<I", fw, len(fw)-4)[0]
    print(f"  末尾4字节: 0x{tail4:08X}")

# 5. 看固件大小是否对齐
print(f"\n固件大小对齐: {len(fw)} % 1024 = {len(fw) % 1024}")
print(f"固件大小对齐: {len(fw)} % 256 = {len(fw) % 256}")
print(f"固件大小对齐: {len(fw)} % 16 = {len(fw) % 16}")
