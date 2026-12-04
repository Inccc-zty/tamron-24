# -*- coding: utf-8 -*-
"""完整验证 M0601 实验固件 + 分析 v5.01 失败原因。"""
import sys, os, io as _io, struct, zlib, tarfile
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from fwtool.sony import fdat

def verify_dat(dat_path, label, expect_major=None, expect_cmd08=None):
    print(f"\n{'='*60}\n=== {label}: {os.path.basename(dat_path)} ===")
    with open(dat_path, 'rb') as f:
        d = f.read()
    # 1. DEND CRC32
    dend_pos = d.rfind(b'DEND')
    body = d[:dend_pos]
    dend_crc = int.from_bytes(d[dend_pos+4:dend_pos+8], 'big')
    calc_crc = zlib.crc32(body) & 0xFFFFFFFF
    print(f"DEND CRC32: 存储=0x{dend_crc:08x} 计算=0x{calc_crc:08x} {'✓' if dend_crc==calc_crc else '✗'}")
    # 2. 解析 chunks
    o = 8
    chunks = {}
    while o + 8 <= len(d):
        L = int.from_bytes(d[o:o+4], 'big')
        c = d[o+4:o+8]
        chunks[c] = d[o+8:o+8+L]
        o += 8 + L
    # 3. 解密 FDAT
    try:
        _, dec = fdat.decryptFdat(_io.BytesIO(chunks[b'FDAT']))
        dec.seek(0)
        ff = fdat.readFdat(_io.BytesIO(dec.read()))
        print(f"FDAT 版本: {ff.version}")
        # 4. 提取 ACCYFIRM.BIN
        ff.firmware.seek(0)
        fw_tar = ff.firmware.read()
        tin = tarfile.open(fileobj=_io.BytesIO(fw_tar), mode='r:')
        for m in tin.getmembers():
            if m.name.endswith('ACCYFIRM.BIN'):
                fw = tin.extractfile(m).read()
                print(f"ACCYFIRM.BIN: {len(fw)}B")
                # 版本三处
                print(f"固件内版本: @0x2DD84 {fw[0x2DD84:0x2DD88].hex()} @0x2DD88 {fw[0x2DD88:0x2DD8C].hex()} @0x2DD8C {fw[0x2DD8C:0x2DD90].hex()}")
                print(f"cmd08 空循环 @0x3BAE2: 0x{fw[0x3BAE2]:02x} (官方=0x4C, 目标=0x18)")
                # 对比官方原版固件
                official_fw = open("F051_24mm_固件明文镜像_STM32.bin", 'rb').read()
                diffs = [i for i in range(len(fw)) if fw[i] != official_fw[i]]
                print(f"与官方原版差异: {len(diffs)} 字节")
                if diffs:
                    # 分组
                    groups = []
                    s = p = diffs[0]
                    for x in diffs[1:]:
                        if x - p > 8:
                            groups.append((s,p)); s = x
                        p = x
                    groups.append((s,p))
                    for s,e in groups:
                        print(f"  差异区 0x{s:05x}-0x{e:05x}: 官方={official_fw[s:e+1].hex()} 新={fw[s:e+1].hex()}")
                break
    except Exception as e:
        import traceback
        print(f"解密/解析失败: {e}")
        traceback.print_exc()

# 验证 M0601 实验固件（要刷的）
verify_dat(r"更新固件_v6.02_文件名实验\FirmwareData_user_AF051SF_LENS_B0202_M0601.dat", "M0601 待刷固件")

# 分析 v5.01（之前显示高版本但失败）
v501 = r"更新固件_v3.04\官方更新工具\FirmwareData_AF051SF_LENS_MOD_v5.01.dat"
if os.path.exists(v501):
    verify_dat(v501, "v5.01 历史固件")
