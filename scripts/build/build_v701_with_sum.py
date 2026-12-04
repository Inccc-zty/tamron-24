#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""F051 v7.01: 修复 accsy.sum CRC 校验（之前所有版本漏掉的关键一步）
基于官方原版, 只改:
  1) 版本号 major 3->7 (镜头现3, 7>3 放行)
  2) cmd08(光圈)空循环上限 @0x03BAE2: 0x4C->0x18 (约3.2倍快)
  3) accsy.sum 里的 CRC32 字段更新为新固件的 CRC32  [关键!]
对焦电机 cmd07 完全不动。
"""
import sys, os, io as _io, struct, zlib, tarfile
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from fwtool.sony import fdat

MAJOR = 0x07
# ---------- 1. 官方原版明文固件 ----------
SRC = os.path.join(HERE, "F051_24mm_固件明文镜像_STM32.bin")
fw = bytearray(open(SRC, "rb").read())
print(f"官方原版固件: {len(fw)}B")

# ---------- 2. 版本号 major 3 -> 7 ----------
ver_map = {
    0x02DD84: (MAJOR, 0x03),
    0x02DD88: (MAJOR, 0x02),
    0x02DD8C: (MAJOR, 0x01),
}
for off, (maj, minr) in ver_map.items():
    old = bytes(fw[off:off+4])
    fw[off+1] = maj; fw[off+2] = minr
    print(f"版本 @0x{off:06X}: {old.hex()} -> {bytes(fw[off:off+4]).hex()}")

# ---------- 3. cmd08 光圈速度 ----------
off_spd = 0x03BAE2
assert fw[off_spd] == 0x4C
fw[off_spd] = 0x18
print(f"cmd08 光圈 @0x{off_spd:06X}: 0x4C(76) -> 0x18(24)  [{76/24:.1f}x快]")
fw = bytes(fw)

# ---------- 4. 计算新固件 CRC32 ----------
new_crc = zlib.crc32(fw) & 0xFFFFFFFF
old_crc = 0xb01c5095
print(f"固件 CRC32: 0x{old_crc:08x} -> 0x{new_crc:08x}")

# ---------- 5. 解密官方 FDAT, 修改 tar ----------
PLAIN   = os.path.join(HERE, "F051_明文FDAT_UDTRFIRM.bin")
ORIGUFU = os.path.join(HERE, "FirmwareData_user_AF051SF_LENS_B0202_M0301.dat")
plain = bytearray(open(PLAIN, "rb").read())
ff = fdat.readFdat(_io.BytesIO(bytes(plain)))
ff.firmware.seek(0)
fw_tar = ff.firmware.read()
tin = tarfile.open(fileobj=_io.BytesIO(fw_tar), mode="r:")

for m in tin.getmembers():
    if m.name.endswith("ACCYFIRM.BIN"):
        content_off = ff.firmware.offset + m.offset_data
        orig_bin = tin.extractfile(m).read()
        assert len(orig_bin) == len(fw)
        plain[content_off:content_off+len(fw)] = fw
        print(f"替换 ACCYFIRM.BIN @plain+0x{content_off:x}")
    elif m.name.endswith("accsy.sum"):
        sum_off = ff.firmware.offset + m.offset_data
        sum_data = tin.extractfile(m).read()
        old_sum = sum_data
        # 替换 CRC 字段（8位hex）
        old_crc_str = ("%08x" % old_crc).encode()
        new_crc_str = ("%08x" % new_crc).encode()
        assert old_crc_str in sum_data, f"sum 里找不到 {old_crc_str}: {sum_data}"
        new_sum = sum_data.replace(old_crc_str, new_crc_str)
        assert len(new_sum) == len(sum_data)
        plain[sum_off:sum_off+len(new_sum)] = new_sum
        print(f"更新 accsy.sum @plain+0x{sum_off:x}")
        print(f"  旧: {old_sum.decode().strip()}")
        print(f"  新: {new_sum.decode().strip()}")

# FDAT 头版本
plain[33] = MAJOR
plain[32] = 0x01
plain = bytes(plain)

# ---------- 6. 重新打包 FDAT + 加密 ----------
new_fdat = _io.BytesIO()
fdat.writeFdat(fdat.FdatFile(model=ff.model, region=ff.region, version="7.01",
    isAccessory=ff.isAccessory,
    firmware=_io.BytesIO(plain[ff.firmware.offset:ff.firmware.offset+ff.firmware.size]),
    fs=_io.BytesIO(plain[ff.fs.offset:ff.fs.offset+ff.fs.size]),), new_fdat)
enc = fdat.encryptFdat(new_fdat, "CXD4132").read()

orig_ufu = open(ORIGUFU, "rb").read()
chunks = []; off = 8
while off < len(orig_ufu):
    (L,) = struct.unpack_from(">I", orig_ufu, off)
    c = orig_ufu[off+4:off+8]; dd = orig_ufu[off+8:off+8+L]
    if c == b"FDAT": dd = enc
    chunks.append((c, dd)); off += 8 + L
out = bytearray(b"\x89UFU\r\n\x1a\n")
for c, dd in chunks:
    if c == b"DEND": continue
    out += struct.pack(">I", len(dd)) + c + dd
crc = zlib.crc32(bytes(out)) & 0xFFFFFFFF
out += struct.pack(">I", 4) + b"DEND" + struct.pack(">I", crc)

# ---------- 7. 输出到新文件夹, 文件名 M0701 ----------
OUTDIR = os.path.join(HERE, "更新固件_v7.01_含CRC校验修复")
os.makedirs(OUTDIR, exist_ok=True)
OUTUFU = os.path.join(OUTDIR, "FirmwareData_user_AF051SF_LENS_B0202_M0701.dat")
open(OUTUFU, "wb").write(bytes(out))
# 复制工具其他文件
src_tool = os.path.join(HERE, "更新固件_v6.01_光圈速度")
for fn in os.listdir(src_tool):
    if not fn.startswith("FirmwareData"):
        import shutil
        shutil.copy(os.path.join(src_tool, fn), os.path.join(OUTDIR, fn))
print(f"\n输出: {OUTUFU} ({len(out)}B)")

# ---------- 8. 往返验证 ----------
blob = bytes(out); ch = {}; o = 8
while o < len(blob):
    (L,) = struct.unpack_from(">I", blob, o); c = blob[o+4:o+8]; dd = blob[o+8:o+8+L]
    ch[c] = dd; o += 8 + L
_, dec2 = fdat.decryptFdat(_io.BytesIO(ch[b"FDAT"]))
dec2.seek(0); ff2 = fdat.readFdat(_io.BytesIO(dec2.read()))
ff2.firmware.seek(0)
tin2 = tarfile.open(fileobj=_io.BytesIO(ff2.firmware.read()), mode="r:")
ok_bin = ok_sum = False
for m in tin2.getmembers():
    if not m.isfile():
        continue
    data = tin2.extractfile(m).read()
    if m.name.endswith("ACCYFIRM.BIN"):
        got_crc = zlib.crc32(data) & 0xFFFFFFFF
        ok_bin = (data == fw)
        print(f"\n往返 ACCYFIRM: 一致={ok_bin}, CRC32=0x{got_crc:08x}")
        print(f"  cmd08 @0x3BAE2=0x{data[0x3BAE2]:02x}")
    if m.name.endswith("accsy.sum"):
        listed = data.decode().split(",")[1]
        ok_sum = (listed == "%08x" % new_crc)
        print(f"往返 accsy.sum 记录CRC={listed}, 与固件匹配={ok_sum}")
print(f"\nFDAT版本={ff2.version}, DEND CRC32=0x{crc:08x}")
print("全部验证通过!" if (ok_bin and ok_sum) else "!!! 验证失败")
sys.exit(0 if (ok_bin and ok_sum) else 1)
