#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""rebuild_v5.py — 阶段1/B2：从原始官方 .dat + 12 字节 diff 一键重建 v5 .dat

输入（只要官方原始 .dat，明文 FDAT 由它现场解密得出，不依赖任何中间产物）：
    FirmwareData_user_AF051SF_LENS_B0202_M0301.dat

流程：
    UFU 分段 -> FDAT 段 CXD4132 解密 -> readFdat -> tar
    -> ACCYFIRM.BIN 上改 12 字节（9 门 + 3 沉淀）+ 3 字节版本 major 3->4
    -> 更新 accsy.sum CRC32 -> writeFdat -> CXD4132 加密
    -> 重组 UFU 段 -> DEND CRC32 -> 输出重建 .dat
    -> 与现有 v5 成品逐字节比对 + 往返验证

用法（推荐，pycryptodome 在项目内）：
  PYTHONPATH=/d/摄影器材研究/腾龙24/tools/_pydeps \
    C:/Users/1/.workbuddy/binaries/python/versions/3.13.12/python.exe rebuild_v5.py

输出（新文件，不覆盖成品）：
  更新固件_光圈提速_v3/FirmwareData_AF051SF_LENS_IRIS_SPEED_v5_rebuilt.dat
"""
import binascii
import hashlib
import io
import os
import struct
import sys
import tarfile
import zlib

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, '..', '..'))
sys.path.insert(0, ROOT)
from fwtool.sony import fdat  # noqa: E402

# 官方原始 .dat（唯一固件输入）
SRC_DAT = os.path.join(ROOT, 'FirmwareData_user_AF051SF_LENS_B0202_M0301.dat')
# 现有成品（只读，用于逐字节比对）
REF_DAT = os.path.join(HERE, '更新固件_光圈提速_v3',
                       'FirmwareData_AF051SF_LENS_IRIS_SPEED_v5.dat')
# 重建产物（新文件，不覆盖成品）
OUT_DAT = os.path.join(HERE, '更新固件_光圈提速_v3',
                       'FirmwareData_AF051SF_LENS_IRIS_SPEED_v5_rebuilt.dat')

VER_MAJOR = 4
MAGIC = b'\x89UFU\r\n\x1a\n'

# 12 字节 diff：9 个上层时间门 + 3 个电机沉淀（与 build_v5_dat.py 完全一致）
GATES = [
    (0x3A01E, 17, 1, '上层 state 0x03'),
    (0x3A060, 11, 1, '上层 state 0x05'),
    (0x3A104, 11, 1, '上层 state 0x0C'),
    (0x3A14A, 17, 1, '上层 state 0x0E'),
    (0x3A186, 11, 1, '上层 state 0x10'),
    (0x3A1F8, 11, 1, '上层 state 0x14'),
    (0x3A23C, 17, 1, '上层 state 0x16'),
    (0x3A278, 11, 1, '上层 state 0x18'),
    (0x3A2E0, 11, 1, '上层 state 0x1C'),
]
SETTLE = [
    (0x49604, 50, 10, '电机 state 1'),
    (0x49644, 50, 10, '电机 state 6'),
    (0x496E2, 50, 10, '电机 state 9'),
]
VER_OFFS = (0x02DD84, 0x02DD88, 0x02DD8C)


def sha256(b):
    return hashlib.sha256(b).hexdigest()


def crc32(b):
    return '%08X' % (binascii.crc32(b) & 0xFFFFFFFF)


def parse_ufu(blob):
    """解析 UFU 容器 -> (segs, order)；DEND 段也作为普通段返回。"""
    assert blob[:8] == MAGIC, '不是 UFU 容器'
    segs, order, off = {}, [], 8
    while off < len(blob):
        (L,) = struct.unpack_from('>I', blob, off)
        c = blob[off + 4:off + 8]
        segs[c] = blob[off + 8:off + 8 + L]
        order.append((c, off, L))
        off += 8 + L
    assert off == len(blob), 'UFU 段解析未到文件尾: %d != %d' % (off, len(blob))
    return segs, order


def apply_patch(fw):
    """在 ACCYFIRM.BIN 字节流上应用 12 字节 diff + 3 字节版本升级。"""
    new_fw = bytearray(fw)
    print('\n--- 12 字节 diff: 9 个上层时间门 ---')
    for off, orig, new, tag in GATES:
        b = new_fw[off:off + 4]
        assert b[0] == 0xB9 and b[1] == 0xF1 and b[2] == orig and b[3] == 0x0F, \
            '@%06X 字节不符: %s (期望 b9 f1 %02x 0f)' % (off, b.hex(), orig)
        new_fw[off + 2] = new
        print('  ✓ @%06X (运行 0x%08X)  %-16s %2d -> %d'
              % (off, 0x08000000 + off, tag, orig, new))
    print('--- 12 字节 diff: 3 个电机沉淀 ---')
    for off, orig, new, tag in SETTLE:
        b = new_fw[off:off + 2]
        assert b[0] == orig and b[1] == 0x20, \
            '@%06X 字节不符: %s (期望 %02x 20)' % (off, b.hex(), orig)
        new_fw[off] = new
        print('  ✓ @%06X (运行 0x%08X)  %-16s %2d -> %d'
              % (off, 0x08000000 + off, tag, orig, new))
    print('--- 版本 major 3 -> %d (3 处) ---' % VER_MAJOR)
    for off in VER_OFFS:
        old = bytes(new_fw[off:off + 4])
        assert new_fw[off + 1] == 3, '@%06X 版本 major 不是 3: %s' % (off, old.hex())
        new_fw[off + 1] = VER_MAJOR
        print('  ✓ @%06X %s -> %s' % (off, old.hex(), bytes(new_fw[off:off + 4]).hex()))
    diff = [i for i in range(len(fw)) if fw[i] != new_fw[i]]
    print('\n共修改 %d 字节 (12 diff + 3 版本), 文件偏移: %s'
          % (len(diff), ', '.join('0x%X' % i for i in diff)))
    assert len(diff) == 15, '改动字节数不是 15: %d' % len(diff)
    return bytes(new_fw)


def rebuild():
    for p in (SRC_DAT,):
        if not os.path.exists(p):
            print('✗ 找不到输入 %s' % p)
            return 1

    orig_ufu = open(SRC_DAT, 'rb').read()
    print('输入 官方 .dat: %s  %d B  sha256=%s'
          % (os.path.basename(SRC_DAT), len(orig_ufu), sha256(orig_ufu)))

    # 1) UFU 分段 -> FDAT 段 -> CXD4132 解密 -> 明文 FDAT
    segs, order = parse_ufu(orig_ufu)
    print('UFU 段: %s' % ', '.join('%s(%d)' % (c.decode('latin1'), L)
                                   for c, _, L in order))
    crypter, dec = fdat.decryptFdat(io.BytesIO(segs[b'FDAT']))
    dec.seek(0)
    plain = bytearray(dec.read())
    print('FDAT 解密: %s  明文 %d B  sha256=%s'
          % (crypter, len(plain), sha256(bytes(plain))))

    # 2) readFdat -> tar -> ACCYFIRM.BIN / accsy.sum
    ff = fdat.readFdat(io.BytesIO(bytes(plain)))
    print('FDAT: model=%s region=%s version=%s'
          % (ff.model, ff.region, ff.version))
    ff.firmware.seek(0)
    tar_bytes = bytearray(ff.firmware.read())
    tin = tarfile.open(fileobj=io.BytesIO(bytes(tar_bytes)), mode='r:')
    tgt = acc = None
    for m in tin.getmembers():
        if m.name.endswith('ACCYFIRM.BIN'):
            tgt = m
        if m.name.endswith('accsy.sum'):
            acc = m
    assert tgt and acc, 'tar 里找不到 ACCYFIRM.BIN / accsy.sum'
    orig_fw = tin.extractfile(tgt).read()
    old_sum = tin.extractfile(acc).read()
    print('tar: %d B  ACCYFIRM.BIN=%d B CRC32=%s  accsy.sum=%r'
          % (len(tar_bytes), len(orig_fw), crc32(orig_fw), old_sum.rstrip(b'\x00')))

    # 3) 应用 12 字节 diff + 版本
    new_fw = apply_patch(orig_fw)
    new_crc = crc32(new_fw)
    print('固件 CRC32: %s -> %s' % (crc32(orig_fw), new_crc))

    # 4) 原地写回 tar（offset_data 相对 tar 开头，不加 firmware.offset）
    fw_off = tgt.offset_data
    tar_bytes[fw_off:fw_off + len(new_fw)] = new_fw
    print('\nACCYFIRM.BIN 在 tar 内偏移=%d' % fw_off)

    # 5) 更新 accsy.sum（v6.01 漏掉的致命一步）
    acc_off = acc.offset_data
    fields = bytes(tar_bytes[acc_off:acc_off + acc.size]).rstrip(b'\x00').split(b',')
    assert fields[1].decode().lower() == crc32(orig_fw).lower(), \
        'accsy.sum CRC 与固件不符: %s vs %s' % (fields[1], crc32(orig_fw))
    fields[1] = new_crc.lower().encode()
    fresh_sum = b','.join(fields)
    assert len(fresh_sum) <= acc.size, 'accsy.sum 新串更长, 需重打 tar'
    fresh_sum = fresh_sum.ljust(acc.size, b'\x00')
    tar_bytes[acc_off:acc_off + acc.size] = fresh_sum
    print('accry.sum: %r -> %r' % (old_sum.rstrip(b'\x00'), fresh_sum.rstrip(b'\x00')))

    # 6) 写回明文 FDAT -> 加密 -> 重组 UFU -> DEND CRC
    new_plain = bytearray(plain)
    new_plain[ff.firmware.offset:ff.firmware.offset + ff.firmware.size] = \
        tar_bytes[:ff.firmware.size]
    new_ver = '%d.%02d' % (VER_MAJOR, int(ff.version.split('.')[1]))
    fdat_buf = io.BytesIO()
    fdat.writeFdat(fdat.FdatFile(
        model=ff.model, region=ff.region, version=new_ver,
        isAccessory=ff.isAccessory,
        firmware=io.BytesIO(bytes(new_plain)[ff.firmware.offset:
                                             ff.firmware.offset + ff.firmware.size]),
        fs=io.BytesIO(bytes(new_plain)[ff.fs.offset:ff.fs.offset + ff.fs.size])),
        fdat_buf)
    enc = fdat.encryptFdat(fdat_buf, crypter).read()
    print('\n新 FDAT: version=%s  加密=%s  密文 %d B' % (new_ver, crypter, len(enc)))

    out = bytearray(MAGIC)
    replaced = False
    for c, _, L in order:
        d = segs[c]
        if c == b'FDAT':
            assert len(enc) == L, 'FDAT 段长度变化 %d -> %d' % (L, len(enc))
            d = enc
            replaced = True
        if c != b'DEND':
            out += struct.pack('>I', len(d)) + c + d
    assert replaced, '没找到 FDAT 段'
    out += struct.pack('>I', 4) + b'DEND' + struct.pack('>I', zlib.crc32(bytes(out)) & 0xFFFFFFFF)
    assert len(out) == len(orig_ufu), '输出大小变化 %d -> %d' % (len(orig_ufu), len(out))
    out = bytes(out)

    os.makedirs(os.path.dirname(OUT_DAT), exist_ok=True)
    open(OUT_DAT, 'wb').write(out)
    print('\n重建产物: %s  %d B  sha256=%s'
          % (os.path.basename(OUT_DAT), len(out), sha256(out)))

    # 7) 与现有成品逐字节比对
    print('\n=== 逐字节比对 ===')
    if not os.path.exists(REF_DAT):
        print('✗ 找不到成品 %s' % REF_DAT)
        return 1
    ref = open(REF_DAT, 'rb').read()
    print('成品: %s  %d B  sha256=%s'
          % (os.path.basename(REF_DAT), len(ref), sha256(ref)))
    if out == ref:
        print('结果: ✓ 逐字节完全一致 (0 处差异)')
    else:
        print('结果: ✗ 不一致')
        if len(out) != len(ref):
            print('  长度不同: %d vs %d' % (len(out), len(ref)))
        n = min(len(out), len(ref))
        diffs = [i for i in range(n) if out[i] != ref[i]]
        print('  前 16 处差异: %s' % ', '.join('0x%X (%02X/%02X)' % (i, out[i], ref[i])
                                             for i in diffs[:16]))
        return 1

    # 8) 往返验证（解密回来，确认 CRC / 补丁 / 版本）
    print('\n=== 往返验证 ===')
    segs2, order2 = parse_ufu(out)
    body_end = next(o for c, o, _ in order2 if c == b'DEND')
    stored = struct.unpack('>I', segs2[b'DEND'])[0]
    calc = zlib.crc32(out[:body_end]) & 0xFFFFFFFF
    print('  DEND CRC: 存储=%08X 计算=%08X  %s' % (stored, calc, '✓' if stored == calc else '✗'))
    _, dec2 = fdat.decryptFdat(io.BytesIO(segs2[b'FDAT']))
    dec2.seek(0)
    ff2 = fdat.readFdat(io.BytesIO(dec2.read()))
    print('  FDAT version=%s (期望 %s)  %s' % (ff2.version, new_ver,
                                              '✓' if ff2.version == new_ver else '✗'))
    ff2.firmware.seek(0)
    tin2 = tarfile.open(fileobj=io.BytesIO(ff2.firmware.read()), mode='r:')
    ok_fw = ok_sum = False
    for m in tin2.getmembers():
        if m.name.endswith('ACCYFIRM.BIN'):
            got = tin2.extractfile(m).read()
            ok_fw = got == new_fw
            print('  ACCYFIRM.BIN 解回: %s  CRC32=%s' % ('✓' if ok_fw else '✗', crc32(got)))
        if m.name.endswith('accsy.sum'):
            got = tin2.extractfile(m).read()
            ok_sum = got == fresh_sum
            print('  accsy.sum 解回: %s' % ('✓' if ok_sum else '✗'))
    if not (stored == calc and ok_fw and ok_sum and ff2.version == new_ver):
        print('✗ 往返验证失败')
        return 1
    print('\n✓✓ B2 达标：一键重建产物与成品逐字节一致，往返验证全绿')
    return 0


if __name__ == '__main__':
    sys.exit(rebuild())
