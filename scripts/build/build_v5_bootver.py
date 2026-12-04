#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""F051 Ver.05 - 尝试改 bootloader 比较版本字段 0x2DD82
在 v4 基础上额外改 0x2DD82: 0x04 -> 0x05
"""
import sys, os, io as _io, struct, zlib, tarfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from fwtool.sony import fdat

# 1. 官方原版明文固件
fw = bytearray(open(os.path.join(HERE, "F051_24mm_固件明文镜像_STM32.bin"), "rb").read())

# 2. 改光圈延时外层循环 20->1
for off in [0x3A44A, 0x3A4A6]:
    fw[off] = 0x01

# 3. 改显示版本号 3.03/3.02/3.01 -> 4.03/4.02/4.01
for off, (maj, minr) in {0x02DD84: (0x04,0x03), 0x02DD88: (0x04,0x02), 0x02DD8C: (0x04,0x01)}.items():
    fw[off+1] = maj
    fw[off+2] = minr

# 4. 关键新增: 改 bootloader 可能比较的版本字段 0x2DD82: 0x04 -> 0x05
print(f"0x2DD82 before: 0x{fw[0x2DD82]:02X}")
fw[0x2DD82] = 0x05
print(f"0x2DD82 after:  0x{fw[0x2DD82]:02X}")

# 同时看看 0x2DD80-0x2DD83 现在的样子
print(f"Version table 0x2DD80: {' '.join(f'{b:02X}' for b in fw[0x2DD80:0x2DD90])}")

new_fw = bytes(fw)
new_crc = zlib.crc32(new_fw) & 0xFFFFFFFF
print(f"New firmware CRC32: 0x{new_crc:08X} (old: 0xB01C5095)")

# 5. 从原 tar 字节里定位并替换
PLAIN = os.path.join(HERE, "F051_明文FDAT_UDTRFIRM.bin")
ORIGUFU = os.path.join(HERE, "FirmwareData_user_AF051SF_LENS_B0202_M0301.dat")
OUTDIR = os.path.join(HERE, "更新固件_Ver05_bootver")
os.makedirs(OUTDIR, exist_ok=True)
OUTUFU = os.path.join(OUTDIR, "FirmwareData_Ver05.dat")

plain = open(PLAIN, "rb").read()
buf = _io.BytesIO(plain)
ff = fdat.readFdat(buf)
fw_off_in_fdat = ff.firmware.offset
fw_size_in_fdat = ff.firmware.size

ff.firmware.seek(0)
orig_tar = bytearray(ff.firmware.read())
print(f"Original tar: {len(orig_tar)}B")

tin = tarfile.open(fileobj=_io.BytesIO(bytes(orig_tar)), mode="r:")
accbin_offset = accbin_size = accsum_offset = accsum_size = None
for m in tin.getmembers():
    if m.name == "1100_accsy/ACCYFIRM.BIN":
        accbin_offset, accbin_size = m.offset_data, m.size
    elif m.name == "1101_accsy_sum/accsy.sum":
        accsum_offset, accsum_size = m.offset_data, m.size
tin.close()
print(f"ACCYFIRM.BIN @ tar+{accbin_offset}, size={accbin_size}")
print(f"accsy.sum   @ tar+{accsum_offset}, size={accsum_size}")

assert len(new_fw) == accbin_size
orig_tar[accbin_offset:accbin_offset+accbin_size] = new_fw

old_sum = bytes(orig_tar[accsum_offset:accsum_offset+accsum_size]).decode("ascii")
fields = old_sum.split(",")
fields[1] = f"{new_crc:08x}"
new_sum = ",".join(fields).encode("ascii")
assert len(new_sum) == accsum_size
orig_tar[accsum_offset:accsum_offset+accsum_size] = new_sum
print(f"accsy.sum: {new_sum.decode().strip()}")

# 6. 替换 plain FDAT
new_plain = bytearray(plain)
new_plain[fw_off_in_fdat:fw_off_in_fdat+fw_size_in_fdat] = orig_tar
new_plain[33] = 0x05  # FDAT version major -> 5
new_plain[32] = 0x01  # FDAT version minor -> 1
new_plain = bytes(new_plain)

# 7. 重加密
new_fdat = _io.BytesIO()
fdat.writeFdat(fdat.FdatFile(
    model=ff.model, region=ff.region, version="5.01",
    isAccessory=ff.isAccessory,
    firmware=_io.BytesIO(new_plain[fw_off_in_fdat:fw_off_in_fdat+fw_size_in_fdat]),
    fs=_io.BytesIO(new_plain[ff.fs.offset:ff.fs.offset+ff.fs.size]),
), new_fdat)
enc = fdat.encryptFdat(new_fdat, "CXD4132").read()
print(f"Re-encrypted FDAT: {len(enc)}B")

# 8. UFU repack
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
print(f"Output: {OUTUFU} ({len(out)}B), DEND CRC=0x{crc:08X}")

# 9. 验证
ch2 = {}
o = 8
while o < len(out):
    L = struct.unpack_from(">I", out, o)[0]
    c = out[o+4:o+8]
    d = out[o+8:o+8+L]
    ch2[c] = d
    o += 8 + L

_, dec2 = fdat.decryptFdat(_io.BytesIO(ch2[b"FDAT"]))
ff2 = fdat.readFdat(_io.BytesIO(dec2.read()))
print(f"\nVerified FDAT version: {ff2.version}")
ff2.firmware.seek(0)
tin2 = tarfile.open(fileobj=_io.BytesIO(ff2.firmware.read()), mode="r:")
for m in tin2.getmembers():
    if m.name.endswith("ACCYFIRM.BIN"):
        got = tin2.extractfile(m).read()
        print(f"Round-trip firmware match: {got == new_fw}")
        print(f"  0x2DD82 in output: 0x{got[0x2DD82]:02X}")
        print(f"  0x2DD85 in output: 0x{got[0x2DD85]:02X}")
        print(f"  0x3A44A in output: 0x{got[0x3A44A]:02X}")
    if m.name.endswith("accsy.sum"):
        s = tin2.extractfile(m).read().decode("ascii")
        print(f"  accsy.sum: {s.strip()}")
