#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""F051 Ver.04 光圈提速固件打包:
   输入 F051_24_Ver04_iris_fast.bin (延时外层 20->1)
   1. 固件内部版本常量 3.03/3.02/3.01 -> 4.00/4.00/4.00
   2. tar 字节替换 ACCYFIRM.BIN
   3. FDAT 头版本 -> 4.00
   4. AES 重加密 + UFU 容器 + DEND CRC
"""
import sys, os, io as _io, struct, zlib, tarfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from fwtool.sony import fdat

# ---------- 1. 读云端改好的明文固件 (延时已改) ----------
MODBIN = os.path.join(HERE, "更新固件_Ver04_光圈提速", "F051_24_Ver04_iris_fast.bin")
fw = bytearray(open(MODBIN, "rb").read())
print(f"输入固件: {len(fw)}B")

# ---------- 2. 改固件内部版本常量 -> 4.00 ----------
# @0x02DD84: 00 03 03 00 (3.03)  @0x02DD88: 00 03 02 00  @0x02DD8C: 00 03 01 00
ver_map = {
    0x02DD84: (0x04, 0x00),
    0x02DD88: (0x04, 0x00),
    0x02DD8C: (0x04, 0x00),
}
print("固件内部版本 -> 4.00:")
for off, (maj, minr) in ver_map.items():
    old = bytes(fw[off:off+4])
    fw[off+1] = maj
    fw[off+2] = minr
    new = bytes(fw[off:off+4])
    print(f"  @0x{off:06X}: {old.hex()} -> {new.hex()}")
fw = bytes(fw)

# ---------- 3. 读官方明文 FDAT, 字节替换 ----------
PLAIN   = os.path.join(HERE, "F051_明文FDAT_UDTRFIRM.bin")
ORIGUFU = os.path.join(HERE, "FirmwareData_user_AF051SF_LENS_B0202_M0301.dat")
OUTUFU  = os.path.join(HERE, "更新固件_Ver04_光圈提速", "FirmwareData_Ver04.dat")

plain = open(PLAIN, "rb").read()
buf = _io.BytesIO(plain)
ff = fdat.readFdat(buf)
ff.firmware.seek(0); fw_tar = ff.firmware.read()
tin = tarfile.open(fileobj=_io.BytesIO(fw_tar), mode="r:")
target = None
for m in tin.getmembers():
    if m.name.endswith("ACCYFIRM.BIN"):
        target = m; orig = tin.extractfile(m).read(); break
assert target and len(orig) == len(fw), f"固件大小不一致: {len(orig)} vs {len(fw)}"
content_off = ff.firmware.offset + target.offset_data
new_plain = bytearray(plain)
new_plain[content_off:content_off+len(fw)] = fw
new_plain = bytes(new_plain)

# FDAT 头版本 -> 4.00 (offset 32 = versionMinor)
new_plain = bytearray(new_plain)
new_plain[32] = 0x00   # versionMinor
new_plain = bytes(new_plain)

# ---------- 4. 重加密 ----------
new_fdat = _io.BytesIO()
fdat.writeFdat(fdat.FdatFile(
    model=ff.model, region=ff.region, version="4.00",
    isAccessory=ff.isAccessory,
    firmware=_io.BytesIO(new_plain[ff.firmware.offset:ff.firmware.offset+ff.firmware.size]),
    fs=_io.BytesIO(new_plain[ff.fs.offset:ff.fs.offset+ff.fs.size]),
), new_fdat)
enc = fdat.encryptFdat(new_fdat, "CXD4132").read()
print(f"重加密 FDAT: {len(enc)}B")

# ---------- 5. UFU 容器 ----------
orig_ufu = open(ORIGUFU, "rb").read()
chunks = []
off = 8
while off < len(orig_ufu):
    (L,) = struct.unpack_from(">I", orig_ufu, off)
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
print(f"\nUFU 容器: {OUTUFU} ({len(out)}B), DEND CRC=0x{crc:08X}")

# ---------- 6. 往返验证 ----------
blob = bytes(out); ch = {}; order = []; o = 8
while o < len(blob):
    (L,) = struct.unpack_from(">I", blob, o)
    c = blob[o+4:o+8]; d = blob[o+8:o+8+L]
    ch[c] = d; order.append((c, o, L)); o += 8 + L
body_end = next(x for t, x, _ in order if t == b"DEND")
assert struct.unpack(">I", ch[b"DEND"])[0] == (zlib.crc32(blob[:body_end]) & 0xFFFFFFFF)
_, dec = fdat.decryptFdat(_io.BytesIO(ch[b"FDAT"]))
dec.seek(0); ff2 = fdat.readFdat(_io.BytesIO(dec.read()))
ff2.firmware.seek(0); tin2 = tarfile.open(fileobj=_io.BytesIO(ff2.firmware.read()), mode="r:")
match = False
for m in tin2.getmembers():
    if m.name.endswith("ACCYFIRM.BIN"):
        got = tin2.extractfile(m).read()
        match = (got == fw)
        break
print(f"往返验证: FDAT版本={ff2.version}, 固件一致={match}")
print(f"固件版本常量: {fw[0x02DD84:0x02DD88].hex()} {fw[0x02DD88:0x02DD8C].hex()} {fw[0x02DD8C:0x02DD90].hex()}")
sys.exit(0 if match else 1)
