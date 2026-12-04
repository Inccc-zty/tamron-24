#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""隔离测试: 只改版本号 3->4, 不改任何延时/电机代码
目的: 验证 bootloader 是否接受重打包后的固件
如果这个能成功更新到 Ver.04, 说明延时修改导致固件崩溃回滚
如果这个也失败, 说明重打包/加密本身被镜头拒绝
"""
import sys, os, io as _io, struct, zlib, tarfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from fwtool.sony import fdat

# 官方原版明文固件
fw = bytearray(open(os.path.join(HERE, "F051_24mm_固件明文镜像_STM32.bin"), "rb").read())

# 只改版本号, 不改延时!
# 版本表: 0x2DD84=3.03, 0x2DD88=3.02, 0x2DD8C=3.01
for off in [0x2DD85, 0x2DD89, 0x2DD8D]:
    fw[off] = 0x04  # major 3->4

# 确认延时字节没动
assert fw[0x3A44A] == 0x14, "延时字节被意外修改!"
assert fw[0x3A4A6] == 0x14, "延时字节被意外修改!"

new_fw = bytes(fw)
new_crc = zlib.crc32(new_fw) & 0xFFFFFFFF
print(f"新固件 CRC32: 0x{new_crc:08X} (原始: 0xB01C5095)")
print(f"延时字节 @0x3A44A: 0x{fw[0x3A44A]:02X} (应为0x14, 未改)")
print(f"延时字节 @0x3A4A6: 0x{fw[0x3A4A6]:02X} (应为0x14, 未改)")
print(f"版本 @0x2DD85: 0x{fw[0x2DD85]:02X} (应为0x04)")

# 读取原始 FDAT
PLAIN   = os.path.join(HERE, "F051_明文FDAT_UDTRFIRM.bin")
ORIGUFU = os.path.join(HERE, "FirmwareData_user_AF051SF_LENS_B0202_M0301.dat")
OUTDIR  = os.path.join(HERE, "测试_只改版本号")
os.makedirs(OUTDIR, exist_ok=True)
OUTUFU  = os.path.join(OUTDIR, "FirmwareData_Ver04.dat")

plain = open(PLAIN, "rb").read()
buf = _io.BytesIO(plain)
ff = fdat.readFdat(buf)
fw_off_in_fdat = ff.firmware.offset
fw_size_in_fdat = ff.firmware.size

ff.firmware.seek(0)
orig_tar = bytearray(ff.firmware.read())

# 定位 tar 内文件
tin = tarfile.open(fileobj=_io.BytesIO(bytes(orig_tar)), mode="r:")
accbin_offset = accsum_offset = None
for m in tin.getmembers():
    if m.name == "1100_accsy/ACCYFIRM.BIN":
        accbin_offset = m.offset_data
    elif m.name == "1101_accsy_sum/accsy.sum":
        accsum_offset = m.offset_data
tin.close()

# 替换固件
orig_tar[accbin_offset:accbin_offset+len(new_fw)] = new_fw

# 更新 accsy.sum CRC
old_sum = bytes(orig_tar[accsum_offset:accsum_offset+77]).decode("ascii")
fields = old_sum.split(",")
fields[1] = f"{new_crc:08x}"
new_sum = ",".join(fields).encode("ascii")
orig_tar[accsum_offset:accsum_offset+77] = new_sum

# 替换 FDAT 内 tar
new_plain = bytearray(plain)
new_plain[fw_off_in_fdat:fw_off_in_fdat+fw_size_in_fdat] = orig_tar
new_plain[33] = 0x04  # FDAT version major
new_plain[32] = 0x01  # FDAT version minor
new_plain = bytes(new_plain)

# 重加密
new_fdat = _io.BytesIO()
fdat.writeFdat(fdat.FdatFile(
    model=ff.model, region=ff.region, version="4.01",
    isAccessory=ff.isAccessory,
    firmware=_io.BytesIO(new_plain[fw_off_in_fdat:fw_off_in_fdat+fw_size_in_fdat]),
    fs=_io.BytesIO(new_plain[ff.fs.offset:ff.fs.offset+ff.fs.size]),
), new_fdat)
enc = fdat.encryptFdat(new_fdat, "CXD4132").read()

# UFU 重打包
orig_ufu = open(ORIGUFU, "rb").read()
chunks = []
off = 8
while off < len(orig_ufu):
    L = struct.unpack_from(">I", orig_ufu, off)[0]
    c = orig_ufu[off+4:off+8]
    d = orig_ufu[off+8:off+8+L]
    if c == b"FDAT":
        d = enc
    chunks.append((c, d))
    off += 8 + L

out = bytearray(b"\x89UFU\r\n\x1a\n")
for c, d in chunks:
    if c == b"DEND":
        continue
    out += struct.pack(">I", len(d)) + c + d
crc = zlib.crc32(bytes(out)) & 0xFFFFFFFF
out += struct.pack(">I", 4) + b"DEND" + struct.pack(">I", crc)
open(OUTUFU, "wb").write(out)
print(f"\n输出: {OUTUFU} ({len(out)}B)")
print(f"DEND CRC=0x{crc:08X}")
