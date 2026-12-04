"""
v22 —— 腾龙 F051 (24mm F/2.8 Di III VXD G2) 光圈提速

本次修改建立在 radare2 对 ACCYFIRM.BIN 的独立反汇编之上，修正了此前 v5-v21 全部
21 次失败尝试的根本性误判：

  1) 0x0803A8B6 写入的 [0x20006DD4+0x48] 不是电机速度，而是位置变化的超时计数上限
     （0x080365B6 处 ldr r1,[r4,0x48] / cmp r0,r1 判超时）。v8 改它、v13 强制它=0，
     都改错了字段。

  2) 真正的光圈电机速度是 [0x20006DD4+0x154]。它由 0x08036504 读出后经
     0x08036C68(dev, val) 下发，最终写入 TIM1->CCR1 / CCR2
     (0x40012C34 / 0x40012C38)，即步进电机驱动占空比 = 实际速度。
     固件自身取值：上电/归位 = 833 (0x341)，故障分支 = 1000，
     复位默认值 = 500 (0x1F4)  <-- 正常工作时就停在这个 500。
     0x08036CA2 处的钳位把范围限制在 [1, 999]。

     21 次尝试中，从未有人真正写过 +0x154 —— 这就是全部失败的原因。

  3) 开机/关机那一瞬间的"快"，走的是完全不同的指令（E-mount opcode 0x08 ->
     0x0803B6C8 / 0x0804A466 / 0x0804AB88 的 4 点归位扫描），它把 +0x154 设成 833。
     所以把正常路径也提到 833 及以上，就能得到"和初始化一样快"。

修改点（BIN 内文件偏移，地址 = 偏移 + 0x08000000）：
  0x36526  ldr.w r1,[r4,0x154]  ->  movw r1, #999     方向1 驱动占空比拉满
  0x3653A  ldr.w r1,[r4,0x154]  ->  movw r1, #999     方向2 驱动占空比拉满
  0x3A44A  cmp r0,#0x14         ->  cmp r0,#0x04      节流空转 20 次 -> 4 次
  0x3A4A6  cmp r0,#0x14         ->  cmp r0,#0x04      节流空转 20 次 -> 4 次

0x3A44A / 0x3A4A6 是 0x0803A442 的两处外层空转上限（20*1000*4 次 nop 调用，
约 8ms/次）。它后面紧跟"等忙标志归零 -> 等忙标志置位"两个真实同步循环，
所以缩短它不会造成失步，只是把纯软件等待砍掉 5 倍。

想更保守（只要和初始化一样快 = 833）：把下面 CCR_VALUE 改成 833 重新构建即可。
"""
import struct, zlib, os, shutil, sys
from Crypto.Cipher import AES

KEY = bytes.fromhex('E3B0C44298FC1C149AFBF4C8996FB924')
SRC = r'PROJECT_ROOT/完整资料汇总\FirmwareData_user_AF051SF_LENS_B0202_M0301.dat'
OUTDIR = r'PROJECT_ROOT/完整资料汇总\成品_v22'
VMJ = 22
CCR_VALUE = 999          # TIM1 CCR 上限值；改 833 = 与开机归位完全一致
THROTTLE = 0x04          # 节流外层循环上限（原 0x14 = 20）
BIN_START = 0x1F600
BIN_SIZE = 391168

# ---------------------------------------------------------------- 解密
d = open(SRC, 'rb').read()
off = 8
chunks, order = {}, []
while off + 8 <= len(d):
    ln = struct.unpack_from('>I', d, off)[0]
    cc = d[off + 4:off + 8].decode('latin1')
    chunks[cc] = d[off + 8:off + 8 + ln]
    order.append((cc, ln))
    off += 8 + ln
    if cc == 'DEND':
        break
print('chunks:', [(c, l) for c, l in order])

fdat_enc = chunks['FDAT']
blocks, plain = [], bytearray()
for i in range(0, len(fdat_enc), 1024):
    dec = AES.new(KEY, AES.MODE_ECB).decrypt(fdat_enc[i:i + 1024])
    size_sf = struct.unpack_from('<H', dec, 2)[0]
    size = size_sf & 0x7FFF
    is_last = (size_sf & 0x8000) != 0
    blocks.append((dec[4:4 + size], is_last))
    plain += dec[4:4 + size]
print(f'plaintext {len(plain)} bytes, BIN @0x{BIN_START:X}, {len(plain)-BIN_START} bytes left')

# ---------------------------------------------------------------- 版本号（3 处，缺一不可）
struct.pack_into('<I', plain, 0x20, (VMJ << 8) | 1)
plain[0x6D960:0x6D964] = f'{VMJ:02d}01'.encode()
plain[0x6D206] = VMJ
plain[0x6D20B] = VMJ
print(f'version -> {VMJ}.01  (UDTRFIRM+0x20, ASCII@0x6D960, bin@0x6D206/0x6D20B)')

# ---------------------------------------------------------------- 补丁
def bin_off(x):
    return BIN_START + x

def patch(hexoff, expect, new, label):
    o = bin_off(hexoff)
    old = bytes(plain[o:o + len(expect)])
    assert old == expect, f'{label}: expected {expect.hex()} got {old.hex()} @0x{hexoff:X}'
    plain[o:o + len(new)] = new
    print(f'  0x{hexoff:05X}  {old.hex(" ")} -> {new.hex(" ")}   {label}')

# movw r1, #999  ==  40 f2 e7 31      （rasm2 -a arm -b 16 汇编校验过）
# movw r1, #833  ==  40 f2 41 31
if CCR_VALUE == 999:
    ccr = bytes.fromhex('40f2e731')
elif CCR_VALUE == 833:
    ccr = bytes.fromhex('40f24131')
else:
    # 通用：imm4=imm16>>12, i=(imm16>>11)&1, imm3=(imm16>>8)&7, imm8=imm16&0xFF
    v = CCR_VALUE
    hw1 = 0xF240 | (((v >> 11) & 1) << 10) | ((v >> 12) & 0xF)
    hw2 = ((((v >> 8) & 7) << 4) | 1) | (v & 0xFF)
    ccr = struct.pack('<HH', hw1, hw2)

print('patches:')
patch(0x36526, bytes.fromhex('d4f85411'), ccr, f'方向1 CCR = {CCR_VALUE}')
patch(0x3653A, bytes.fromhex('d4f85411'), ccr, f'方向2 CCR = {CCR_VALUE}')
patch(0x3A44A, bytes.fromhex('1428'), bytes([THROTTLE, 0x28]), f'节流外层 #1 {THROTTLE} (原 0x14)')
patch(0x3A4A6, bytes.fromhex('1428'), bytes([THROTTLE, 0x28]), f'节流外层 #2 {THROTTLE} (原 0x14)')

# ---------------------------------------------------------------- 三层 CRC
bin_data = bytes(plain[BIN_START:BIN_START + BIN_SIZE])
new_bin_crc = zlib.crc32(bin_data) & 0xFFFFFFFF
sum_abs = 0x7F200
sum_end = plain.index(b'ACCYFIRM.BIN,', sum_abs) + len(b'ACCYFIRM.BIN,')
fields = bytearray(plain[sum_abs:sum_end]).decode().split(',')
old_crc = fields[1]
fields[1] = f'{new_bin_crc:08x}'
new_sum = ','.join(fields).encode()
plain[sum_abs:sum_abs + len(new_sum)] = new_sum
print(f'accsy.sum CRC32 {old_crc} -> {fields[1]}')

hdr_crc = zlib.crc32(bytes(plain[0x0C:0x200])) & 0xFFFFFFFF
struct.pack_into('<I', plain, 0x08, hdr_crc)
print(f'UDTRFIRM header CRC32 -> {hdr_crc:08x}')

# ---------------------------------------------------------------- 重打包
new_blocks, pos = [], 0
for orig_data, is_last in blocks:
    sz = len(orig_data)
    new_blocks.append((bytes(plain[pos:pos + sz]), is_last))
    pos += sz

new_fdat = bytearray()
for data, is_last in new_blocks:
    size_sf = len(data)
    if is_last:
        size_sf |= 0x8000
    blk = struct.pack('<H', size_sf) + data
    blk = blk.ljust(1020, b'\xff')
    checksum = sum(struct.unpack_from('<H', blk, i)[0] for i in range(0, len(blk), 2)) & 0xFFFF
    blk = struct.pack('<H', checksum) + blk
    new_fdat += AES.new(KEY, AES.MODE_ECB).encrypt(blk)

out = bytearray(b'\x89UFU\r\n\x1a\n')
for cc, ln in order:
    if cc == 'DEND':
        continue
    data = chunks[cc]
    if cc == 'FDAT':
        data = bytes(new_fdat)
    out += struct.pack('>I', len(data)) + cc.encode() + data
dend_crc = zlib.crc32(bytes(out)) & 0xFFFFFFFF
out += struct.pack('>I', 4) + b'DEND' + struct.pack('>I', dend_crc)

os.makedirs(OUTDIR, exist_ok=True)
outpath = os.path.join(OUTDIR, f'FirmwareData_user_AF051SF_LENS_B0202_M{VMJ:02d}01.dat')
open(outpath, 'wb').write(bytes(out))
print(f'\nBUILT: {outpath}  ({len(out)} bytes)  DEND CRC32 = {dend_crc:08X}')

# 原始镜像（用于刷机目录）
tmpl = r'PROJECT_ROOT/修正版_v40_CRC修复\v44_BIN内部版本号修复'
if os.path.isdir(tmpl):
    testdir = os.path.join(OUTDIR, f'刷机_v{VMJ:02d}')
    if os.path.exists(testdir):
        shutil.rmtree(testdir)
    shutil.copytree(tmpl, testdir)
    shutil.copy2(outpath, os.path.join(testdir, 'FirmwareData_user_AF051SF_LENS_B0202_M0301.dat'))
    print(f'刷机目录: {testdir}')
    print('  目录内 .dat 必须保持原名 FirmwareData_user_AF051SF_LENS_B0202_M0301.dat')
else:
    print(f'(未找到刷机模板目录 {tmpl}，只生成 .dat)')
