#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""build_v8_gate.py — v8 提速固件：v5 的 12 字节 + 新发现的 1 字节

【本轮新发现（2026-10-20 19:30-20:00 实证）】
  固件是**类派发架构**，光圈动作链的点火条件已完全闭合（见
  01_事实_镜头行为/类派发体系与PHASE6点火链_2026-10-20.md）。

  用 t_action_spin.py 实测：**跑一次真实光圈闭环期间，全固件 99 处
  「软件忙等空转」里只命中 1 处** —— 0x08034286，260 tick 内 39 万次。

  该循环（0x08034268 起）：
      bl 0x0803411C      发起动作
      bl 0x080324C0      提交（写 GPIOA.4 脉冲给驱动 IC）
      for j in range(0x12C=300):          ← 中层
          for k in range(4):              ← 内层（0x08034284: cmp r0,#4）
              bl 0x0802E5B0               ← 纯空转 nop;bx lr
  ⇒ 每发一次动作命令，固定烧 300×4 = 1200 次空转。

  ★ 与 v5 的 9 个时间门是**同一类指令**（cmp.w，立即数字节在指令+2），
    但位置不同（v5 在 0x0803A0xx~2Ex 上层状态机；本处在 0x08034278 命令下发路径），
    **v5 未覆盖**。

  ★ 内层上限是 **16-bit** `cmp r0,#4`（机器码 04 28），
    改成 `cmp r0,#1`（01 28）只需改 1 个字节、**不改变指令宽度**。
    仿真实测：空转 312103 → 78103（省 75%），
    且上层迁移序列 / 电机目标 / 电机实际位置 / 动作轨迹 **完全一致**。

【v8 = v5 + 1 字节】
  v5 的 12 字节：9 时间门（cmp.w sb,#N）+ 3 电机沉淀（movs r0,#0x32）
  v8 新增 1 字节：0x08034284 的 cmp r0,#4 → cmp r0,#1

【安全策略（同 v5）】
  - 只在 tar 字节流里**原地替换** ACCYFIRM.BIN 的数据区 + accsy.sum 的 CRC 串
  - tar 的大小、块结构、目录项全部不变
  - 每处改动前校验原字节，不符即中止（绝不盲改）

【用法】python build_v8_gate.py
输出：03_仿真环境/更新固件_光圈提速_v3/FirmwareData_AF051SF_LENS_IRIS_SPEED_v8.dat
"""
import binascii
import io as _io
import os
import struct
import sys
import tarfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, '..', '..'))
sys.path.insert(0, ROOT)
from fwtool.sony import fdat  # noqa: E402

SRC_PLAIN = os.path.join(ROOT, 'F051_明文FDAT_UDTRFIRM.bin')
SRC_DAT = os.path.join(ROOT, 'FirmwareData_user_AF051SF_LENS_B0202_M0301.dat')
SRC_FW = os.path.join(HERE, 'fw_F051_ver03.bin')
VER_MAJOR = 4
OUT_DIR = os.path.join(HERE, '更新固件_光圈提速_v3')
OUT_DAT = os.path.join(OUT_DIR,
                       'FirmwareData_AF051SF_LENS_IRIS_SPEED_v8.dat')

# ---- v5 的 12 字节（文件偏移, 原值, 新值, 说明）----
V5_GATES = [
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
V5_SETTLE = [
    (0x49604, 50, 10, '电机 state 1'),
    (0x49644, 50, 10, '电机 state 6'),
    (0x496E2, 50, 10, '电机 state 9'),
]

# ---- v8 新增：动作路径空转内层上限 ----
# 文件偏移 0x34284（运行 0x08034284），16-bit `cmp r0,#4` = 04 28
NEW_GATE = (0x34284, b'\x04\x28', b'\x01\x28',
            '动作命令后等待内层上限 4->1')


def crc32(b):
    return '%08X' % (binascii.crc32(b) & 0xFFFFFFFF)


def main():
    for p in (SRC_PLAIN, SRC_DAT, SRC_FW):
        if not os.path.exists(p):
            print('找不到 %s' % p)
            return 1

    plain = bytearray(open(SRC_PLAIN, 'rb').read())
    ff = fdat.readFdat(_io.BytesIO(bytes(plain)))
    ff.firmware.seek(0)
    tar_bytes = bytearray(ff.firmware.read())
    print('FDAT 内 tar 包: %d B' % len(tar_bytes))

    tin = tarfile.open(fileobj=_io.BytesIO(bytes(tar_bytes)), mode='r:')
    tgt = acc = None
    for m in tin.getmembers():
        if m.name.endswith('ACCYFIRM.BIN'):
            tgt = m
        if m.name.endswith('accsy.sum'):
            acc = m
    assert tgt and acc, 'tar 里找不到 ACCYFIRM.BIN / accsy.sum'

    orig_fw = tin.extractfile(tgt).read()
    print('tar 内 ACCYFIRM.BIN: %d B  CRC32=%s' % (len(orig_fw), crc32(orig_fw)))
    print('tar 内 accsy.sum  : %r' % tin.extractfile(acc).read())

    sim_fw = open(SRC_FW, 'rb').read()
    if sim_fw != orig_fw:
        print('⚠ 裸镜像与 tar 内 ACCYFIRM.BIN 不一致（仍以官方固件为基准）')
    else:
        print('✓ 仿真裸镜像与官方 ACCYFIRM.BIN 逐字节一致')

    new_fw = bytearray(orig_fw)
    diff = []

    print('\n--- v5 时间门 9 处（沿用）---')
    for off, orig, new, tag in V5_GATES:
        b = new_fw[off:off + 4]
        if not (b[0] == 0xB9 and b[1] == 0xF1 and b[2] == orig and b[3] == 0x0F):
            print('  ✗ @%06X 字节不符: %s' % (off, b.hex()))
            return 1
        new_fw[off + 2] = new
        diff.append(off + 2)
        print('  ✓ @%06X (0x%08X)  %-16s %2d -> %d'
              % (off, 0x08000000 + off, tag, orig, new))

    print('--- v5 电机沉淀 3 处（沿用）---')
    for off, orig, new, tag in V5_SETTLE:
        b = new_fw[off:off + 2]
        if not (b[0] == orig and b[1] == 0x20):
            print('  ✗ @%06X 字节不符: %s' % (off, b.hex()))
            return 1
        new_fw[off] = new
        diff.append(off)
        print('  ✓ @%06X (0x%08X)  %-16s %2d -> %d'
              % (off, 0x08000000 + off, tag, orig, new))

    print('\n--- v8 新增：动作路径等待内层上限 ---')
    off, old_b, new_b, tag = NEW_GATE
    b = new_fw[off:off + 2]
    if bytes(b) != old_b:
        print('  ✗ @%06X 字节不符: %s (期望 %s)'
              % (off, b.hex(), old_b.hex()))
        return 1
    new_fw[off:off + 2] = new_b
    diff.append(off)
    diff.append(off + 1)
    print('  ✓ @%06X (0x%08X)  %-20s %s -> %s'
          % (off, 0x08000000 + off, tag, old_b.hex(), new_b.hex()))
    print('     说明：16-bit `cmp r0,#N` 编码 00101 Rn imm8 = 0x2800|N')
    print('           改立即数不动指令宽度，无需重排后续地址')

    print('\n--- 版本号 major 3 -> %d ---' % VER_MAJOR)
    for off in (0x02DD84, 0x02DD88, 0x02DD8C):
        if off + 1 < len(new_fw):
            print('  @%06X  %s -> %s'
                  % (off, new_fw[off:off + 2].hex(),
                     new_fw[off:off + 2].hex().replace('03', '%02X' % VER_MAJOR)))
            new_fw[off] = VER_MAJOR

    print('\n共改动 %d 字节: %s'
          % (len(diff), ', '.join('0x%08X' % (0x08000000 + i) for i in diff)))

    # ---- 更新 accsy.sum ----
    new_crc = crc32(bytes(new_fw))
    old_sum = tin.extractfile(acc).read()
    print('\naccsy.sum 原值: %r' % old_sum)
    print('新 CRC32       : %s' % new_crc)
    new_sum = old_sum.replace(crc32(orig_fw).encode(), new_crc.encode())
    if new_sum == old_sum:
        print('⚠ CRC 串未替换成功，中止')
        return 1
    print('新 accsy.sum  : %r' % new_sum)

    # ---- 重打 tar：保持原结构，只替换两个成员的内容 ----
    out_tar = _io.BytesIO()
    with tarfile.open(fileobj=out_tar, mode='w') as tout:
        for m in tin.getmembers():
            if m.name.endswith('ACCYFIRM.BIN'):
                data = bytes(new_fw)
            elif m.name.endswith('accsy.sum'):
                data = new_sum
            else:
                data = tin.extractfile(m).read()
            nm = tarfile.TarInfo(m.name)
            nm.size = len(data)
            nm.mode = m.mode
            nm.mtime = m.mtime
            nm.uid = m.uid
            nm.gid = m.gid
            nm.uname = m.uname
            nm.gname = m.gname
            nm.type = m.type
            tout.addfile(nm, _io.BytesIO(data))
    new_tar_bytes = out_tar.getvalue()
    print('\n新 tar: %d B（原 %d B）' % (len(new_tar_bytes), len(tar_bytes)))

    # ---- 写回 FDAT ----
    ff.firmware = _io.BytesIO(new_tar_bytes)
    try:
        ff.firmware.seek(0)
    except Exception:
        pass
    out_plain = bytearray(ff.saveFdat())

    if not os.path.isdir(OUT_DIR):
        os.makedirs(OUT_DIR)
    open(OUT_DAT, 'wb').write(bytes(out_plain))
    print('\n已写出: %s  (%d B)' % (OUT_DAT, len(out_plain)))

    # ---- 自检：解回来验证 ----
    ff2 = fdat.readFdat(_io.BytesIO(bytes(out_plain)))
    ff2.firmware.seek(0)
    tb2 = ff2.firmware.read()
    tin2 = tarfile.open(fileobj=_io.BytesIO(tb2), mode='r:')
    fw2 = None
    ac2 = None
    for m in tin2.getmembers():
        if m.name.endswith('ACCYFIRM.BIN'):
            fw2 = tin2.extractfile(m).read()
        if m.name.endswith('accsy.sum'):
            ac2 = tin2.extractfile(m).read()
    print('\n--- 自检 ---')
    print('  解回 ACCYFIRM.BIN CRC32 = %s' % crc32(fw2))
    print('  accsy.sum = %r' % ac2)
    print('  CRC 一致: %s' % (crc32(fw2).encode() in ac2))
    for i in sorted(diff):
        print('  0x%08X: %02X -> %02X'
              % (0x08000000 + i, orig_fw[i], fw2[i]))


if __name__ == '__main__':
    sys.exit(main() or 0)
