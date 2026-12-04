#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""F051 v6.01: 基于官方原版固件, 只改两处
   1) 版本号 major 3->6 (镜头现5.x, 必须递进)
   2) cmd08(光圈)空循环上限 @0x03BAE2: 0x4C(76) -> 0x18(24)  [约3.2倍快]
   其余字节与官方完全一致"""
import sys, os, io as _io, struct, zlib, tarfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from fwtool.sony import fdat

# ---------- 1. 基础 = 官方原版固件 ----------
SRC = os.path.join(HERE, "F051_24mm_固件明文镜像_STM32.bin")
fw = bytearray(open(SRC, "rb").read())
print(f"官方原版固件: {len(fw)}B")

# ---------- 2. 版本号 major 3 -> 6 ----------
ver_map = {
    0x02DD84: (0x06, 0x03),   # 3.03 -> 6.03
    0x02DD88: (0x06, 0x02),   # 3.02 -> 6.02
    0x02DD8C: (0x06, 0x01),   # 3.01 -> 6.01
}
print("固件内部版本 MAJOR 修改 (3 -> 6):")
for off, (maj, minr) in ver_map.items():
    old = bytes(fw[off:off+4])
    fw[off+1] = maj; fw[off+2] = minr
    print(f"  @0x{off:06X}: {old.hex()} -> {bytes(fw[off:off+4]).hex()}")

# ---------- 3. cmd08 光圈空循环上限 @0x03BAE2: 0x4C -> 0x18 ----------
off_spd = 0x03BAE2
old = fw[off_spd]
assert old == 0x4C, f"意外值 0x{old:02X} @0x03BAE2 (应为0x4C)"
fw[off_spd] = 0x18
print(f"cmd08 光圈空循环上限 @0x03BAE2: 0x{old:02X}(76) -> 0x{fw[off_spd]:02X}(24)  [约{76/24:.1f}x快]")
fw = bytes(fw)

NEWFW = os.path.join(HERE, "F051_iris_speed_cmd08_v601.bin")
open(NEWFW, "wb").write(fw)
print(f"新固件已存: {NEWFW}")

# ---------- 4. 重打包 (FDAT头 major=6) ----------
PLAIN   = os.path.join(HERE, "F051_明文FDAT_UDTRFIRM.bin")
ORIGUFU = os.path.join(HERE, "FirmwareData_user_AF051SF_LENS_B0202_M0301.dat")
OUTUFU  = os.path.join(HERE, "FirmwareData_AF051SF_LENS_IRIS_SPEED_v6.01.dat")

plain = open(PLAIN, "rb").read()
buf = _io.BytesIO(plain)
ff = fdat.readFdat(buf)
ff.firmware.seek(0); fw_tar = ff.firmware.read()
tin = tarfile.open(fileobj=_io.BytesIO(fw_tar), mode="r:")
target=None
for m in tin.getmembers():
    if m.name.endswith("ACCYFIRM.BIN"):
        target=m; orig=tin.extractfile(m).read(); break
assert target and len(orig)==len(fw)
content_off = ff.firmware.offset + target.offset_data
new_plain = bytearray(plain)
new_plain[content_off:content_off+len(fw)] = fw
new_plain[33] = 0x06   # versionMajor
new_plain[32] = 0x01   # versionMinor
new_plain = bytes(new_plain)

new_fdat = _io.BytesIO()
fdat.writeFdat(fdat.FdatFile(model=ff.model, region=ff.region, version="6.01",
    isAccessory=ff.isAccessory,
    firmware=_io.BytesIO(new_plain[ff.firmware.offset:ff.firmware.offset+ff.firmware.size]),
    fs=_io.BytesIO(new_plain[ff.fs.offset:ff.fs.offset+ff.fs.size]),), new_fdat)
enc = fdat.encryptFdat(new_fdat, "CXD4132").read()

orig_ufu = open(ORIGUFU, "rb").read()
chunks=[]; off=8
while off < len(orig_ufu):
    (L,)=struct.unpack_from(">I",orig_ufu,off); c=orig_ufu[off+4:off+8]; d=orig_ufu[off+8:off+8+L]
    if c==b"FDAT": d=enc
    chunks.append((c,d)); off+=8+L
out=bytearray(b"\x89UFU\r\n\x1a\n")
for c,d in chunks:
    if c==b"DEND": continue
    out += struct.pack(">I",len(d))+c+d
crc=zlib.crc32(bytes(out))&0xFFFFFFFF
out += struct.pack(">I",4)+b"DEND"+struct.pack(">I",crc)
open(OUTUFU,"wb").write(out)
print(f"重打包: {OUTUFU} ({len(out)}B)")

# ---------- 5. 往返验证 ----------
blob=bytes(out); ch={}; order=[]; o=8
while o<len(blob):
    (L,)=struct.unpack_from(">I",blob,o); c=blob[o+4:o+8]; d=blob[o+8:o+8+L]
    ch[c]=d; order.append((c,o,L)); o+=8+L
body_end=next(x for t,x,_ in order if t==b"DEND")
assert struct.unpack(">I",ch[b"DEND"])[0]==(zlib.crc32(blob[:body_end])&0xFFFFFFFF)
_,dec=fdat.decryptFdat(_io.BytesIO(ch[b"FDAT"]))
dec.seek(0); ff2=fdat.readFdat(_io.BytesIO(dec.read()))
ff2.firmware.seek(0); tin2=tarfile.open(fileobj=_io.BytesIO(ff2.firmware.read()),mode="r:")
match=False
for m in tin2.getmembers():
    if m.name.endswith("ACCYFIRM.BIN"):
        got=tin2.extractfile(m).read(); match=(got==fw); break
# 差异统计
diff=[i for i in range(len(orig)) if orig[i]!=fw[i]]
print(f"往返: FDAT版本={ff2.version}, 固件一致={match}")
print(f"  固件内部版本: {fw[0x02DD84:0x02DD88].hex()} {fw[0x02DD88:0x02DD8C].hex()} {fw[0x02DD8C:0x02DD90].hex()}")
print(f"  cmd08空循环 @0x03BAE2: 0x{fw[0x03BAE2]:02X}")
print(f"  与官方差异 {len(diff)} 字节, 位置: {[hex(0x08000000+i) for i in diff]}")
print("  工具将显示: 现在版本 5 / 更新版本 6  -> 6>5 放行")
sys.exit(0 if match else 1)
EOF_PRINT=None
