#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""F051 Ver.04 光圈提速 — 字节级替换 tar 内容, 保持大小完全不变
改: 外层循环 0x14(20) -> 0x01(1)
改: 版本号 3.03/3.02/3.01 -> 4.03/4.02/4.01
改: accsy.sum 里的 CRC32 为新固件 CRC
"""
import sys, os, io as _io, struct, zlib, tarfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from fwtool.sony import fdat

# ---------- 1. 官方原版明文固件 ----------
fw = bytearray(open(os.path.join(HERE, "F051_24mm_固件明文镜像_STM32.bin"), "rb").read())

# ---------- 2. 改光圈延时外层循环 20->1 ----------
for off in [0x3A44A, 0x3A4A6]:
    fw[off] = 0x01

# ---------- 3. 改版本号 ----------
for off, (maj, minr) in {0x02DD84: (0x04,0x03), 0x02DD88: (0x04,0x02), 0x02DD8C: (0x04,0x01)}.items():
    fw[off+1] = maj
    fw[off+2] = minr

new_fw = bytes(fw)
new_crc = zlib.crc32(new_fw) & 0xFFFFFFFF
print(f"新固件 CRC32: 0x{new_crc:08X} (旧: 0xB01C5095)")

# ---------- 4. 从原 tar 字节里定位并直接替换 ----------
PLAIN   = os.path.join(HERE, "F051_明文FDAT_UDTRFIRM.bin")
ORIGUFU = os.path.join(HERE, "FirmwareData_user_AF051SF_LENS_B0202_M0301.dat")
OUTDIR  = os.path.join(HERE, "更新固件_Ver04_光圈提速")
OUTUFU  = os.path.join(OUTDIR, "FirmwareData_Ver04.dat")

plain = open(PLAIN, "rb").read()
buf = _io.BytesIO(plain)
ff = fdat.readFdat(buf)
fw_off_in_fdat = ff.firmware.offset
fw_size_in_fdat = ff.firmware.size

# 取原始 tar 字节
ff.firmware.seek(0)
orig_tar = bytearray(ff.firmware.read())
print(f"原始 tar: {len(orig_tar)}B")

# 用 tarfile 定位 ACCYFIRM.BIN 和 accsy.sum 在 tar 里的 offset
tin = tarfile.open(fileobj=_io.BytesIO(bytes(orig_tar)), mode="r:")
accbin_offset = None
accbin_size = None
accsum_offset = None
accsum_size = None
for m in tin.getmembers():
    if m.name == "1100_accsy/ACCYFIRM.BIN":
        accbin_offset = m.offset_data
        accbin_size = m.size
    elif m.name == "1101_accsy_sum/accsy.sum":
        accsum_offset = m.offset_data
        accsum_size = m.size
tin.close()
print(f"ACCYFIRM.BIN @ tar+{accbin_offset}, size={accbin_size}")
print(f"accsy.sum   @ tar+{accsum_offset}, size={accsum_size}")

# 替换 ACCYFIRM.BIN (大小相同)
assert len(new_fw) == accbin_size
orig_tar[accbin_offset:accbin_offset+accbin_size] = new_fw

# 替换 accsy.sum (77B, 后面是 0x0A 结尾)
old_sum = bytes(orig_tar[accsum_offset:accsum_offset+accsum_size]).decode("ascii")
fields = old_sum.split(",")
fields[1] = f"{new_crc:08x}"
new_sum = ",".join(fields).encode("ascii")
assert len(new_sum) == accsum_size
orig_tar[accsum_offset:accsum_offset+accsum_size] = new_sum
print(f"accsy.sum 已更新: {new_sum.decode().strip()}")

# ---------- 5. 替换 plain FDAT 里的 firmware tar ----------
new_plain = bytearray(plain)
new_plain[fw_off_in_fdat:fw_off_in_fdat+fw_size_in_fdat] = orig_tar

# FDAT 头版本 -> 4.01
new_plain[33] = 0x04
new_plain[32] = 0x01
new_plain = bytes(new_plain)

# ---------- 6. 重加密 ----------
new_fdat = _io.BytesIO()
fdat.writeFdat(fdat.FdatFile(
    model=ff.model, region=ff.region, version="4.01",
    isAccessory=ff.isAccessory,
    firmware=_io.BytesIO(new_plain[fw_off_in_fdat:fw_off_in_fdat+fw_size_in_fdat]),
    fs=_io.BytesIO(new_plain[ff.fs.offset:ff.fs.offset+ff.fs.size]),
), new_fdat)
enc = fdat.encryptFdat(new_fdat, "CXD4132").read()
print(f"重加密 FDAT: {len(enc)}B")

# ---------- 7. UFU 重打包 ----------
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
print(f"UFU: {OUTUFU} ({len(out)}B), DEND CRC=0x{crc:08X}")

# ---------- 8. 往返验证 ----------
ch2 = {}
o = 8
while o < len(out):
    L = struct.unpack_from(">I", out, o)[0]
    c = out[o+4:out+8]
    d = out[o+8:o+8+L]
    ch2[c] = d
    o += 8 + L

_, dec2 = fdat.decryptFdat(_io.BytesIO(ch2[b"FDAT"]))
ff2 = fdat.readFdat(_io.BytesIO(dec2.read()))
ff2.firmware.seek(0)
tin2 = tarfile.open(fileobj=_io.BytesIO(ff2.firmware.read()), mode="r:")
for m in tin2.getmembers():
    if m.name.endswith("ACCYFIRM.BIN"):
        got = tin2.extractfile(m).read()
        print(f"\n往返: 固件一致={got == new_fw}")
    if m.name.endswith("accsy.sum"):
        s = tin2.extractfile(m).read().decode("ascii")
        sum_crc = int(s.split(",")[1], 16)
        actual_crc = zlib.crc32(got) & 0xFFFFFFFF
        print(f"accsy.sum: {s.strip()}")
        print(f"CRC 匹配: sum=0x{sum_crc:08X} actual=0x{actual_crc:08X} -> {sum_crc == actual_crc}")
