#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""F051 固件版本号提升 + 重打包: 修改版固件 + UDTRFIRM头 version 3.01 -> 3.02
解决官方工具'版本已是最新,无需更新'拦截"""
import sys, os, io as _io, struct, zlib, tarfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from fwtool.sony import fdat

PLAIN   = os.path.join(HERE, "F051_明文FDAT_UDTRFIRM.bin")
MODBIN  = os.path.join(HERE, "F051_speed_mod_slow2fast.bin")
ORIGUFU = os.path.join(HERE, "FirmwareData_user_AF051SF_LENS_B0202_M0301.dat")
NEW_VER = "3.02"   # 版本号提升到 3.02 (> 当前 3.01)
OUTUFU  = os.path.join(HERE, "FirmwareData_user_AF051SF_LENS_B0202_M0301_MOD.dat")

# ---------- 1. 明文 FDAT + 定位 ACCYFIRM.BIN ----------
plain = open(PLAIN, "rb").read()
buf = _io.BytesIO(plain)
ff = fdat.readFdat(buf)
print(f"原版本: {ff.version}")

ff.firmware.seek(0); fw_tar = ff.firmware.read()
tin = tarfile.open(fileobj=_io.BytesIO(fw_tar), mode="r:")
mod = open(MODBIN, "rb").read()
target = None
for m in tin.getmembers():
    if m.name.endswith("ACCYFIRM.BIN"):
        target = m; orig = tin.extractfile(m).read(); break
assert target, "未找到 ACCYFIRM.BIN"
assert len(orig) == len(mod), "固件大小必须一致"
content_off = ff.firmware.offset + target.offset_data
print(f"ACCYFIRM.BIN: 明文FDAT偏移 {content_off}, {len(orig)}B == 修改版 {len(mod)}B")

# ---------- 2. 组装新明文 FDAT: 替换固件 + 提升版本号 ----------
new_plain = bytearray(plain)
new_plain[content_off:content_off+len(mod)] = mod      # 替换固件
new_plain = bytes(new_plain)

# UDTRFIRM 头版本字段 (versionMinor@32, versionMajor@33)
mj = new_plain[33]; mn = new_plain[32]
new_mj, new_mn = map(int, NEW_VER.split("."))
print(f"头版本: major=0x{mj:X}({mj}) minor=0x{mn:X}({mn}) -> 改为 {NEW_VER}")
new_plain = bytearray(new_plain)
new_plain[33] = new_mj
new_plain[32] = new_mn
new_plain = bytes(new_plain)

# ---------- 3. writeFdat 重算校验和 + 加密 ----------
new_fdat = _io.BytesIO()
fdat.writeFdat(fdat.FdatFile(
    model=ff.model, region=ff.region, version=NEW_VER, isAccessory=ff.isAccessory,
    firmware=_io.BytesIO(new_plain[ff.firmware.offset:ff.firmware.offset+ff.firmware.size]),
    fs=_io.BytesIO(new_plain[ff.fs.offset:ff.fs.offset+ff.fs.size]),
), new_fdat)
enc = fdat.encryptFdat(new_fdat, "CXD4132").read()
print(f"重加密 FDAT: {len(enc)}B")

# ---------- 4. UFU 重打包 + DEND CRC ----------
orig = open(ORIGUFU, "rb").read()
chunks = []; off = 8
while off < len(orig):
    (length,) = struct.unpack_from(">I", orig, off)
    ctype = orig[off+4:off+8]; data = orig[off+8:off+8+length]
    if ctype == b"FDAT": data = enc
    chunks.append((ctype, data)); off += 8+length
out = bytearray(b"\x89UFU\r\n\x1a\n")
for ctype, data in chunks:
    if ctype == b"DEND": continue
    out += struct.pack(">I", len(data)) + ctype + data
crc = zlib.crc32(bytes(out)) & 0xFFFFFFFF
out += struct.pack(">I", 4) + b"DEND" + struct.pack(">I", crc)
open(OUTUFU, "wb").write(out)
print(f"UFU 写出: {OUTUFU} ({len(out)}B) DEND CRC=0x{crc:08X}")

# ---------- 5. 往返验证 ----------
blob = bytes(out); chunks={}; order=[]; off=8
while off < len(blob):
    (L,)=struct.unpack_from(">I",blob,off); c=blob[off+4:off+8]; d=blob[off+8:off+8+L]
    chunks[c]=d; order.append((c,off,L)); off+=8+L
body_end=next(o for t,o,_ in order if t==b"DEND")
assert struct.unpack(">I",chunks[b"DEND"])[0]==(zlib.crc32(blob[:body_end])&0xFFFFFFFF)
_,dec = fdat.decryptFdat(_io.BytesIO(chunks[b"FDAT"]))
dec.seek(0); ff2=fdat.readFdat(_io.BytesIO(dec.read()))
ff2.firmware.seek(0); tin2=tarfile.open(fileobj=_io.BytesIO(ff2.firmware.read()),mode="r:")
match=False
for m in tin2.getmembers():
    if m.name.endswith("ACCYFIRM.BIN"):
        got=tin2.extractfile(m).read(); match=(got==mod); break
print(f"往返验证: 新版本={ff2.version}, 固件与修改版一致={match}")
print("→ 用新 MOD.dat 刷入, 工具会判定为 3.02>3.01, 允许更新")
sys.exit(0 if match else 1)
EOF_PRINT=None
