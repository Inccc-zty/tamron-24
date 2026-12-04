#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""F051 诊断固件: 只把版本号 3.0 -> 4.0 (minor=0), 完全不动任何速度参数.
目的: 验证"镜头是否只接受 X.0 整档版本" + "固件能否真正刷入".
如果这个纯版本号固件能刷进去(镜头显示4.0) -> 证明刷写正常, 之前4.01/5.01/6.01因minor非0被拒.
如果还是刷不进(版本停留3.0) -> 镜头拒绝写入, 需排查校验/连接. """
import sys, os, io as _io, struct, zlib, tarfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from fwtool.sony import fdat

# ---------- 1. 基础 = 官方原版固件 ----------
SRC = os.path.join(HERE, "F051_24mm_固件明文镜像_STM32.bin")
fw = bytearray(open(SRC, "rb").read())
orig = bytes(fw)
print(f"官方原版固件: {len(fw)}B")

# ---------- 2. 只改版本号 major 3 -> 4, minor 全部归 0 (4.0) ----------
ver_map = {
    0x02DD84: (0x04, 0x00),   # 3.03 -> 4.00
    0x02DD88: (0x04, 0x00),   # 3.02 -> 4.00
    0x02DD8C: (0x04, 0x00),   # 3.01 -> 4.00
}
print("固件内部版本号修改 (仅版本号, 不动速度):")
for off, (maj, minr) in ver_map.items():
    old = bytes(fw[off:off+4])
    assert old[0]==0x00 and old[1]==0x03, f"@0x{off:X} 意外 {old.hex()}"
    fw[off+1] = maj; fw[off+2] = minr
    print(f"  @0x{off:06X}: {old.hex()} -> {bytes(fw[off:off+4]).hex()}")
fw = bytes(fw)

# ---------- 3. 断言: 速度参数保持官方原值 (cmd07/cmd08 均为官方字节) ----------
assert fw[0x03BAE2] == 0x4C, "cmd08空循环应保持0x4C(官方)"
assert fw[0x03B398:0x03B39C] == bytes.fromhex("b0f5fa7f"), "cmd07循环A应保持官方B0F5FA7F"
print("速度参数确认: cmd08空循环=0x4C(官方), cmd07循环A=B0F5FA7F(官方) — 均未改动")

NEWFW = os.path.join(HERE, "F051_ver400_diag.bin")
open(NEWFW, "wb").write(fw)
print(f"诊断固件已存: {NEWFW}")

# ---------- 4. 重打包 (FDAT头 major=4, minor=0) ----------
PLAIN   = os.path.join(HERE, "F051_明文FDAT_UDTRFIRM.bin")
ORIGUFU = os.path.join(HERE, "FirmwareData_user_AF051SF_LENS_B0202_M0301.dat")
OUTUFU  = os.path.join(HERE, "FirmwareData_user_AF051SF_LENS_B0202_M0301_Ver400_DIAG.dat")

plain = open(PLAIN, "rb").read()
buf = _io.BytesIO(plain)
ff = fdat.readFdat(buf)
ff.firmware.seek(0); fw_tar = ff.firmware.read()
tin = tarfile.open(fileobj=_io.BytesIO(fw_tar), mode="r:")
target=None
for m in tin.getmembers():
    if m.name.endswith("ACCYFIRM.BIN"):
        target=m; orig_tar=tin.extractfile(m).read(); break
assert target and len(orig_tar)==len(fw)
content_off = ff.firmware.offset + target.offset_data
new_plain = bytearray(plain)
new_plain[content_off:content_off+len(fw)] = fw
new_plain[33] = 0x04   # versionMajor
new_plain[32] = 0x00   # versionMinor
new_plain = bytes(new_plain)

new_fdat = _io.BytesIO()
fdat.writeFdat(fdat.FdatFile(model=ff.model, region=ff.region, version="4.00",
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
diff=[i for i in range(len(orig)) if orig[i]!=fw[i]]
print(f"往返: FDAT版本={ff2.version}, 固件一致={match}")
print(f"  固件内部版本: {fw[0x02DD84:0x02DD88].hex()} {fw[0x02DD88:0x02DD8C].hex()} {fw[0x02DD8C:0x02DD90].hex()}")
print(f"  与官方差异 {len(diff)} 字节: {[hex(0x08000000+i) for i in diff]}")
print("  工具将显示: 现在版本 3 / 更新版本 4 -> 4>3 放行")
sys.exit(0 if match else 1)
EOF_PRINT=None
