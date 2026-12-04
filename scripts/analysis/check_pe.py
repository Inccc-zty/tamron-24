#!/usr/bin/env python3
# -*- coding: utf-8 -*-
import struct

def pe_info(path):
    data = open(path, "rb").read()
    pe_off = struct.unpack_from('<I', data, 0x3C)[0]
    # COFF header
    coff = pe_off + 4
    num_sections = struct.unpack_from('<H', data, coff+2)[0]
    opt_hdr_size = struct.unpack_from('<H', data, coff+16)[0]
    opt = coff + 20
    # Optional header magic
    magic = struct.unpack_from('<H', data, opt)[0]
    # Data directories start
    if magic == 0x10b:  # PE32
        dd_off = opt + 96
    else:  # PE32+
        dd_off = opt + 112
    # Certificate table = data dir index 4
    cert_rva = struct.unpack_from('<I', data, dd_off + 4*8)[0]
    cert_size = struct.unpack_from('<I', data, dd_off + 4*8 + 4)[0]
    print(f"文件: {path}")
    print(f"  大小: {len(data)}B")
    print(f"  sections: {num_sections}, opt_hdr: {opt_hdr_size}")
    print(f"  证书表: RVA=0x{cert_rva:X}, size={cert_size}B")
    # 找最后一个 section 的末尾
    sec_off = opt + opt_hdr_size
    max_raw = 0
    for i in range(num_sections):
        s = sec_off + i*40
        raw_size = struct.unpack_from('<I', data, s+16)[0]
        raw_ptr = struct.unpack_from('<I', data, s+20)[0]
        end = raw_ptr + raw_size
        if end > max_raw:
            max_raw = end
    print(f"  最后 section 末尾: 0x{max_raw:X}")
    print(f"  overlay (附加数据) 开始: 0x{max_raw:X}, 大小: {len(data)-max_raw}B")
    return data

orig = pe_info(r"PROJECT_ROOT/更新固件_Ver04_光圈提速\Update_F051_24_Ver03.exe")
print()
new = pe_info(r"PROJECT_ROOT/更新固件_Ver04_光圈提速\Update_F051_24_Ver04.exe")
