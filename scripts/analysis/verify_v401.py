#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""最终核实 v4.01: 官方exe重解 -> 逐字节diff, 确认只有版本号+电机速度两处改动"""
import os, sys, io, struct, zipfile, tarfile, zlib
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from fwtool.sony import fdat

print("="*72)
print("① 从官方 exe 独立重解官方固件")
print("="*72)
zf = zipfile.ZipFile(os.path.join(HERE,"F051_Update_Ver03.exe"))
ufu_name = [n for n in zf.namelist() if "FirmwareData" in n and n.lower().endswith(".dat")][0]
official_ufu = zf.read(ufu_name)
ch={}; o=8
while o<len(official_ufu):
    (L,)=struct.unpack_from(">I",official_ufu,o); c=official_ufu[o+4:o+8]; d=official_ufu[o+8:o+8+L]
    ch[c]=d; o+=8+L
_,dec=fdat.decryptFdat(io.BytesIO(ch[b"FDAT"])); dec.seek(0)
ff=fdat.readFdat(io.BytesIO(dec.read()))
ff.firmware.seek(0); tin=tarfile.open(fileobj=io.BytesIO(ff.firmware.read()),mode="r:")
official=None
for m in tin.getmembers():
    if m.name.endswith("ACCYFIRM.BIN"): official=tin.extractfile(m).read(); break
print(f"官方固件: {len(official)}B, 官方FDAT版本={ff.version}")

print("\n" + "="*72)
print("② 逐字节 diff 官方 vs v4.01 修改版")
print("="*72)
mod = open(os.path.join(HERE,"F051_speed_mod_slow2fast_v401.bin"),"rb").read()
assert len(official)==len(mod), "大小不一致!"
diffs=[i for i in range(len(official)) if official[i]!=mod[i]]
print(f"总差异字节: {len(diffs)}")
cl=[]; s=p=diffs[0] if diffs else None
for i in (diffs[1:] if diffs else []):
    if i==p+1: p=i; continue
    cl.append((s,p)); s=p=i
if diffs: cl.append((s,p))
for a,b in cl:
    print(f"  簇 0x{a:06X}-0x{b:06X} ({b-a+1}B):")
    print(f"    官方: {official[max(0,a-4):b+5].hex()}")
    print(f"    修改: {mod[max(0,a-4):b+5].hex()}")

print("\n" + "="*72)
print("③ 逐处语义核实")
print("="*72)
allok=True
def ck(name,cond,detail=""):
    global allok
    mark="PASS" if cond else "FAIL"
    if not cond: allok=False
    print(f"  [{mark}] {name} {detail}")
# 版本号(3处 major 字节)
ck("版本@0x02DD84 major 3->4 (3.03->4.03)",
   official[0x02DD84:0x02DD88]==bytes.fromhex("00030300") and mod[0x02DD84:0x02DD88]==bytes.fromhex("00040300"),
   f"{official[0x02DD84:0x02DD88].hex()}->{mod[0x02DD84:0x02DD88].hex()}")
ck("版本@0x02DD88 major 3->4 (3.02->4.02)",
   official[0x02DD88:0x02DD8C]==bytes.fromhex("00030200") and mod[0x02DD88:0x02DD8C]==bytes.fromhex("00040200"),
   f"{official[0x02DD88:0x02DD8C].hex()}->{mod[0x02DD88:0x02DD8C].hex()}")
ck("版本@0x02DD8C major 3->4 (3.01->4.01 当前版本)",
   official[0x02DD8C:0x02DD90]==bytes.fromhex("00030100") and mod[0x02DD8C:0x02DD90]==bytes.fromhex("00040100"),
   f"{official[0x02DD8C:0x02DD90].hex()}->{mod[0x02DD8C:0x02DD90].hex()}")
# 电机速度(光圈慢速)
ck("电机速度@0x03B398 慢速500->快速100",
   official[0x03B398:0x03B39C]==bytes.fromhex("B0F5FA7F") and mod[0x03B398:0x03B39C]==bytes.fromhex("B0F1640F"),
   f"{official[0x03B398:0x03B39C].hex()}->{mod[0x03B398:0x03B39C].hex()}")

print("\n" + "="*72)
print("④ 验证可刷文件 MOD.dat 往返解出 == v4.01")
print("="*72)
m=open(os.path.join(HERE,"FirmwareData_user_AF051SF_LENS_B0202_M0301_MOD.dat"),"rb").read()
mo=8; mch={}
while mo<len(m):
    (L,)=struct.unpack_from(">I",m,mo); c=m[mo+4:mo+8]; d=m[mo+8:mo+8+L]; mch[c]=d; mo+=8+L
_,mdec=fdat.decryptFdat(io.BytesIO(mch[b"FDAT"])); mdec.seek(0)
mff=fdat.readFdat(io.BytesIO(mdec.read()))
ck("MOD.dat FDAT头版本=4.01", mff.version=="4.01", mff.version)
mff.firmware.seek(0); mtin=tarfile.open(fileobj=io.BytesIO(mff.firmware.read()),mode="r:")
got=None
for mm in mtin.getmembers():
    if mm.name.endswith("ACCYFIRM.BIN"): got=mtin.extractfile(mm).read(); break
ck("MOD.dat 解出固件 == v4.01 修改版", got==mod)
# DEND CRC
body_end=None; mo2=8
while mo2<len(m):
    (L,)=struct.unpack_from(">I",m,mo2); c=m[mo2+4:mo2+8]
    if c==b"DEND": body_end=mo2; break
    mo2+=8+L
ck("MOD.dat DEND CRC 有效", struct.unpack(">I",mch[b"DEND"])[0]==(zlib.crc32(m[:body_end])&0xFFFFFFFF))

print("\n" + "="*72)
print(f"结论: {'✅ 改动严格只有 2 处(版本号+电机速度), 无其他改动' if allok and len(cl)==4 else '❌ 需检查'}")
print("="*72)
print(f"差异总览: {len(cl)} 个簇, {len(diffs)} 字节")
print("  - 3 处: 固件内部版本号 major 3→4 (@0x02DD84/88/8C, 每处1字节)")
print("  - 1 处: 光圈电机慢速延时 500→100 (@0x03B398, 3字节)")
print("  - 其余 {0} 字节与官方完全一致".format(len(official)-len(diffs)))
sys.exit(0 if allok and len(cl)==4 else 1)
EOF_PRINT=None
