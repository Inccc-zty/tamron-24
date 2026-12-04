# -*- coding: utf-8 -*-
"""正确验证：UFU容器→FDAT→解密→tar→ACCYFIRM.BIN，检查cmd08速度字节和版本号。"""
import sys, os, io, struct, zlib, tarfile
HERE = r"PROJECT_ROOT/"
sys.path.insert(0, HERE)
from fwtool.sony import fdat

def parse_ufu(path):
    blob = open(path, "rb").read()
    assert blob[:8] == b"\x89UFU\r\n\x1a\n", "bad magic"
    chunks, off = {}, 8
    while off < len(blob):
        (length,) = struct.unpack_from(">I", blob, off)
        ctype = blob[off+4:off+8]
        chunks[ctype] = blob[off+8:off+8+length]
        off += 8 + length
    return chunks

def inspect(path, label):
    print(f"\n===== {label} =====")
    chunks = parse_ufu(path)
    print(f"UFU chunks: {[t.decode() for t in chunks]}")
    if b"FDAT" not in chunks:
        print("  无 FDAT chunk"); return None
    fdat_block = chunks[b"FDAT"]
    crypter, dec = fdat.decryptFdat(io.BytesIO(fdat_block))
    dec.seek(0)
    plain = dec.read()
    ff = fdat.readFdat(io.BytesIO(plain))
    print(f"解密器={crypter} FDAT版本={ff.version} model=0x{ff.model:X}")
    fw = ff.firmware
    fw.seek(0)
    fw_bytes = fw.read()
    try:
        tar = tarfile.open(fileobj=io.BytesIO(fw_bytes))
        for n in tar.getnames():
            if n.upper().endswith('.BIN'):
                bin_data = tar.extractfile(n).read()
                print(f"  {n}: {len(bin_data)} 字节")
                print(f"  版本区 @0x2DD84: {bin_data[0x2DD84:0x2DD90].hex()}  (前4B=版本常量)")
                print(f"  cmd08 空循环上限 @0x3BAE2 = 0x{bin_data[0x3BAE2]:02X}  (官方=0x4C, v6.01改=0x18)")
                # 版本常量3处
                for off in [0x2DD84, 0x2DD88, 0x2DD8C]:
                    print(f"    @0x{off:06X}: {bin_data[off:off+4].hex()}")
                return bin_data
    except Exception as e:
        print(f"  tar 解析失败: {e}")
    return None

print(">>> 官方原版(工作目录)")
b1 = inspect(r"PROJECT_ROOT/FirmwareData_user_AF051SF_LENS_B0202_M0301.dat", "官方原版")
print("\n>>> 更新固件_v6.01_光圈速度 文件夹内")
b2 = inspect(r"PROJECT_ROOT/更新固件_v6.01_光圈速度\FirmwareData_user_AF051SF_LENS_B0202_M0301.dat", "v6.01文件夹")

if b1 is not None and b2 is not None:
    print("\n===== 关键字节对比 =====")
    print(f"cmd08 @0x3BAE2: 原版=0x{b1[0x3BAE2]:02X}  v6.01文件夹=0x{b2[0x3BAE2]:02X}")
    print(f"版本 @0x2DD84: 原版={b1[0x2DD84:0x2DD88].hex()}  v6.01文件夹={b2[0x2DD84:0x2DD88].hex()}")
