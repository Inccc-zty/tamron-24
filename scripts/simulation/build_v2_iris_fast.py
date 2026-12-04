#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
build_v2_iris_fast.py — 腾龙 F051 光圈提速固件构建（v2 轮次，2026-10-17）

基于本轮逆向结论（见 光圈提速_逆向分析_2026-10-17.md §8 方案A）:
  补丁: 文件 offset 0x497C4  `cmp r7, #3` -> `cmp r7, #1`
        光圈执行器 0x0804970A 的每步等待从 3 tick(3ms) 降为 1 tick(1ms)
        纯立即数改动, 不动任何分支/状态机结构 (v37 教训)
  版本: M0301 -> M0401 (FDAT 头 + 三处常量), 让官方更新器放行
  校验: accsy.sum 内 CRC32 更新 + 外层 DEND CRC32 重算 + 全程往返验证

用法:
  python build_v2_iris_fast.py              # 标准: 3->1 tick (约3x提速)
  python build_v2_iris_fast.py --aggressive # 激进: 3->0 tick (完全去掉每步等待, 风险高)
  python build_v2_iris_fast.py --no-bump    # 不升版本号 (仅供 SWD 直刷测试)
"""
import sys, os, io as _io, struct, zlib, tarfile, shutil

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)                      # PROJECT_ROOT/
sys.path.insert(0, ROOT)
from fwtool.sony import fdat                      # 只读复用老打包模块 (未改动)

AGGRESSIVE = '--aggressive' in sys.argv
NO_BUMP    = '--no-bump' in sys.argv

MAJOR, MINOR = 0x04, 0x01                          # M0401

# ---------- 0. 防呆: 干净原版 ----------
SRC = os.path.join(HERE, 'fw_F051_ver03.bin')
fw = bytearray(open(SRC, 'rb').read())
ORIG_CRC = 0x0b01c5095
assert len(fw) == 391168, '镜像大小不对'
assert zlib.crc32(fw) & 0xFFFFFFFF == ORIG_CRC, '源镜像 CRC 不符, 不是干净原版!'
print(f'源镜像校验 OK: {len(fw)}B, CRC32=0x{ORIG_CRC:08x}')

# ---------- 1. 补丁: 每步等待 3 tick -> 1 tick ----------
OFF_WAIT = 0x497C4                                 # VA 0x080497C4
expect = bytes([0x03, 0x2F])                       # cmp r7, #3
assert fw[OFF_WAIT:OFF_WAIT+2] == expect, \
    f'补丁点字节不符: {fw[OFF_WAIT:OFF_WAIT+2].hex()} (期望 {expect.hex()})'
if AGGRESSIVE:
    fw[OFF_WAIT:OFF_WAIT+2] = bytes([0x00, 0x2F])  # cmp r7, #0 -> 立即放行
    print(f'补丁 @0x{OFF_WAIT:06X}: cmp r7,#3 -> cmp r7,#0  [激进: 去掉每步等待]')
else:
    fw[OFF_WAIT:OFF_WAIT+2] = bytes([0x01, 0x2F])  # cmp r7, #1
    print(f'补丁 @0x{OFF_WAIT:06X}: cmp r7,#3 -> cmp r7,#1  [每步 3ms -> 1ms, ~3x]')

# ---------- 2. 版本号 M0301 -> M0401 ----------
if not NO_BUMP:
    ver_map = {
        0x02DD84: (MAJOR, 0x03),                  # 固件内版本串 1: 3.03 -> 4.03
        0x02DD88: (MAJOR, 0x02),                  # 固件内版本串 2: 3.02 -> 4.02
        0x02DD8C: (MAJOR, 0x01),                  # 固件内版本串 3: 3.01 -> 4.01
    }
    for off, (maj, minr) in ver_map.items():
        old = bytes(fw[off:off+4])
        assert old[0] == 0 and old[3] == 0, f'版本常量格式意外 @0x{off:06X}: {old.hex()}'
        fw[off+1] = maj; fw[off+2] = minr
        print(f'版本 @0x{off:06X}: {old.hex()} -> {bytes(fw[off:off+4]).hex()}')
else:
    print('版本号保持不变 (M0301)')

fw = bytes(fw)
new_crc = zlib.crc32(fw) & 0xFFFFFFFF
print(f'新固件 CRC32: 0x{ORIG_CRC:08x} -> 0x{new_crc:08x}')

# ---------- 3. 解密官方 FDAT, 改 tar ----------
PLAIN   = os.path.join(ROOT, 'F051_明文FDAT_UDTRFIRM.bin')
ORIGUFU = os.path.join(ROOT, 'FirmwareData_user_AF051SF_LENS_B0202_M0301.dat')
plain = bytearray(open(PLAIN, 'rb').read())
ff = fdat.readFdat(_io.BytesIO(bytes(plain)))
ff.firmware.seek(0)
fw_tar = ff.firmware.read()
tin = tarfile.open(fileobj=_io.BytesIO(fw_tar), mode='r:')

for m in tin.getmembers():
    if m.name.endswith('ACCYFIRM.BIN'):
        content_off = ff.firmware.offset + m.offset_data
        orig_bin = tin.extractfile(m).read()
        assert len(orig_bin) == len(fw), 'tar 内固件长度不符'
        assert zlib.crc32(orig_bin) & 0xFFFFFFFF == ORIG_CRC, 'tar 内固件不是原版'
        plain[content_off:content_off+len(fw)] = fw
        print(f'替换 ACCYFIRM.BIN @plain+0x{content_off:x}')
    elif m.name.endswith('accsy.sum'):
        sum_off = ff.firmware.offset + m.offset_data
        sum_data = tin.extractfile(m).read()
        old_crc_str = ('%08x' % ORIG_CRC).encode()
        new_crc_str = ('%08x' % new_crc).encode()
        assert old_crc_str in sum_data, f'accsy.sum 里找不到旧 CRC: {sum_data}'
        new_sum = sum_data.replace(old_crc_str, new_crc_str)
        assert len(new_sum) == len(sum_data)
        plain[sum_off:sum_off+len(new_sum)] = new_sum
        print(f'更新 accsy.sum @plain+0x{sum_off:x}')
        print(f'  旧: {sum_data.decode().strip()}')
        print(f'  新: {new_sum.decode().strip()}')

# FDAT 头版本 (plain+32=minor, +33=major)
if not NO_BUMP:
    plain[33] = MAJOR
    plain[32] = MINOR
    print(f'FDAT 头版本: -> {MINOR}.{MAJOR} (M{MAJOR:02d}{MINOR:02d})')
plain = bytes(plain)

# ---------- 4. 重新打包 FDAT + 加密 + UFU ----------
new_fdat = _io.BytesIO()
fdat.writeFdat(fdat.FdatFile(model=ff.model, region=ff.region,
    version='%d.%02d' % (MAJOR, MINOR) if not NO_BUMP else ff.version,
    isAccessory=ff.isAccessory,
    firmware=_io.BytesIO(plain[ff.firmware.offset:ff.firmware.offset+ff.firmware.size]),
    fs=_io.BytesIO(plain[ff.fs.offset:ff.fs.offset+ff.fs.size]),), new_fdat)
enc = fdat.encryptFdat(new_fdat, 'CXD4132').read()

orig_ufu = open(ORIGUFU, 'rb').read()
chunks = []; off = 8
while off < len(orig_ufu):
    (L,) = struct.unpack_from('>I', orig_ufu, off)
    c = orig_ufu[off+4:off+8]; dd = orig_ufu[off+8:off+8+L]
    if c == b'FDAT': dd = enc
    chunks.append((c, dd)); off += 8 + L
out = bytearray(b'\x89UFU\r\n\x1a\n')
for c, dd in chunks:
    if c == b'DEND': continue
    out += struct.pack('>I', len(dd)) + c + dd
crc = zlib.crc32(bytes(out)) & 0xFFFFFFFF
out += struct.pack('>I', 4) + b'DEND' + struct.pack('>I', crc)

# ---------- 5. 输出 ----------
tag = 'aggr' if AGGRESSIVE else ('nobump' if NO_BUMP else 'v2')
OUTDIR = os.path.join(HERE, f'更新固件_光圈提速_{tag}')
os.makedirs(OUTDIR, exist_ok=True)
# 5a. 明文 BIN (供 SWD 直刷 / 留档)
bin_name = f'F051_24_Ver{MAJOR:02d}_iris_fast_{tag}.bin'
open(os.path.join(OUTDIR, bin_name), 'wb').write(fw)
# 5b. UFU dat (供官方更新器)
dat_name = f'FirmwareData_user_AF051SF_LENS_B0202_M{MAJOR:02d}{MINOR:02d}.dat'
OUTUFU = os.path.join(OUTDIR, dat_name)
open(OUTUFU, 'wb').write(bytes(out))
print(f'\n输出目录: {OUTDIR}')
print(f'  {bin_name} ({len(fw)}B)  <- SWD 直刷用这个')
print(f'  {dat_name} ({len(out)}B)  <- 官方更新器用这个')

# ---------- 6. 往返验证 ----------
print('\n===== 往返验证 =====')
blob = bytes(out); ch = {}; o = 8
while o < len(blob):
    (L,) = struct.unpack_from('>I', blob, o); c = blob[o+4:o+8]; dd = blob[o+8:o+8+L]
    ch[c] = dd; o += 8 + L
_, dec2 = fdat.decryptFdat(_io.BytesIO(ch[b'FDAT']))
dec2.seek(0); ff2 = fdat.readFdat(_io.BytesIO(dec2.read()))
ff2.firmware.seek(0)
tin2 = tarfile.open(fileobj=_io.BytesIO(ff2.firmware.read()), mode='r:')
ok_bin = ok_sum = False
for m in tin2.getmembers():
    if not m.isfile(): continue
    data = tin2.extractfile(m).read()
    if m.name.endswith('ACCYFIRM.BIN'):
        ok_bin = (data == fw)
        print(f'ACCYFIRM 一致={ok_bin}, CRC32=0x{zlib.crc32(data) & 0xFFFFFFFF:08x}')
        print(f'  补丁点 @0x497C4 = {data[0x497C4:0x497C6].hex()} (期望 {"002f" if AGGRESSIVE else "012f"})')
        if not NO_BUMP:
            print(f'  版本常量 = {data[0x02DD84:0x02DD84+4].hex()} / {data[0x02DD88:0x02DD88+4].hex()} / {data[0x02DD8C:0x02DD8C+4].hex()}')
    if m.name.endswith('accsy.sum'):
        listed = data.decode().split(',')[1]
        ok_sum = (listed == '%08x' % new_crc)
        print(f'accsy.sum 记录CRC={listed}, 与固件匹配={ok_sum}')
print(f'FDAT版本={ff2.version}, DEND CRC32=0x{crc:08x}')
print('全部验证通过!' if (ok_bin and ok_sum) else '!!! 验证失败')
sys.exit(0 if (ok_bin and ok_sum) else 1)
