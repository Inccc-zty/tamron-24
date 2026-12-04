# -*- coding: utf-8 -*-
"""
v35 —— 腾龙 F051 光圈提速：步长基准翻倍（cal[0x64] 350 -> 700）

=====================================================================
一、依据（全部有代码依据，见交接文档 AD/AF 节）

1. 步长基准 = cal[0x64] * 4 / 5
   0x08034E5A  r0 = cal[0x64]              ; F051 = 350
   0x08034E5C  lsls r0, r0, #2             ; *4 = 1400
   0x08034E60  udiv r0, r0, #5             ; /5 = 280
   0x08034E62  str  r0, [0x20007D78+0x10]  ; ★ 全片唯一写点

2. 槽52 (handler 表 0x0804C568[52] = 0x0803CC28) 读它：
   0x0803CD70  ldr.w r1, [fp, 0x10]        ; fp = 0x20007D78
   0x0803CD78  muls r1, r0, r1             ; * N
   0x0803CD7A  lsls r0, r1, #2             ; *4
   0x0803CD7E  udiv r4, r0, #3             ; /3  => 每趟推进 373*N

3. 钳位（保证不会过冲）：
   0x0803CD8A  cmp sl, r4 ; bge 0x0803CD9A
   0x0803CD8E  ldrh r0, [r8, 1]            ; 距离 < 步长 => 直接取【目标】
   0x0803CD92  strh r0, [r1, 2]            ; 写入 [0x20007FF0+2]

=====================================================================
二、本版修改（唯一一处，2 字节等长替换）

  BIN+0x4D0A0  0x0804D0A0  0x015E (350) -> 0x02BC (700)

  效果：步长基准 280 -> 560
        每趟推进 373 -> 746 计数
        1/3 档 = 512 计数
        原版需 2 趟(512/373->2)   => 33.3 ms/档
        本版 1 趟(746>512,钳位)  => 约 16.7 ms/档  ★ 快约一倍

=====================================================================
三、与 v27 的区别（v27 实测无效，不矛盾）

  v27  350 -> 256 : 基准 280->204, 每趟 373->272
                   512/373->2趟, 512/272->2趟   ★趟数不变 => 无变化（符合实测）
  v35  350 -> 700 : 基准 280->560, 每趟 373->746
                   512/373->2趟, 512/746->1趟   ★趟数减半 => 预期变快

=====================================================================
四、判读（重要）

- 明显变快（接近一倍）        -> 成功，靶子正确
- 只有正常拨光圈变快、开机不变 -> 成功，定位准确
- 变快但有顿挫/停错档         -> 力度偏大（机械跟不上 2 倍速）
- ★ 完全无变化 ★             -> 【高价值阴性】说明用户实测的 33ms/档
                                不走槽52这条路径（handler 52+41 都不是），
                                则本文件整套机制需重估
- 光圈不动/异常/报错         -> 立即回刷 v32

版本号 VMJ=35 = 0x23，机身会显示 23。
"""
import struct, zlib, os, shutil
from Crypto.Cipher import AES

KEY = bytes.fromhex('E3B0C44298FC1C149AFBF4C8996FB924')
SRC = r'PROJECT_ROOT/完整资料汇总\FirmwareData_user_AF051SF_LENS_B0202_M0301.dat'
OUTDIR = r'PROJECT_ROOT/完整资料汇总\成品_v36'
VMJ = 36                 # 0x24 -> 机身显示 24
BIN_START = 0x1F600
BIN_SIZE = 391168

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

fdat_enc = chunks['FDAT']
blocks, plain = [], bytearray()
for i in range(0, len(fdat_enc), 1024):
    dec = AES.new(KEY, AES.MODE_ECB).decrypt(fdat_enc[i:i + 1024])
    size_sf = struct.unpack_from('<H', dec, 2)[0]
    size = size_sf & 0x7FFF
    is_last = (size_sf & 0x8000) != 0
    blocks.append((dec[4:4 + size], is_last))
    plain += dec[4:4 + size]


def patch(hexoff, expect, new, label):
    o = BIN_START + hexoff
    old = bytes(plain[o:o + len(expect)])
    assert old == expect, '%s: expected %s got %s @0x%X' % (label, expect.hex(), old.hex(), hexoff)
    assert len(expect) == len(new), '必须等长替换'
    plain[o:o + len(new)] = new
    print('  0x%05X  %s -> %s   %s' % (hexoff, old.hex(' '), new.hex(' '), label))


# ---- 补丁：唯一一处 ----
print('patches:')
patch(0x4D0A0, bytes.fromhex('5E01'), bytes.fromhex('0100'),
      '★反向极端诊断: cal[0x64] 350 -> 1  (x4/5=0 -> r4=0 -> 回退 r4=1, 每趟只走1计数)')

# ---- 版本号三处 ----
struct.pack_into('<I', plain, 0x20, (VMJ << 8) | 1)
plain[0x6D960:0x6D964] = ('%02d01' % VMJ).encode()
plain[0x6D206] = VMJ
plain[0x6D20B] = VMJ
print('  version -> %d.01 (0x%02X)  机身应显示 %02X' % (VMJ, VMJ, VMJ))

# ---- CRC：accsy.sum / UDTRFIRM头 / DEND ----
bin_data = bytes(plain[BIN_START:BIN_START + BIN_SIZE])
new_bin_crc = zlib.crc32(bin_data) & 0xFFFFFFFF
sum_abs = 0x7F200
sum_end = plain.index(b'ACCYFIRM.BIN,', sum_abs) + len(b'ACCYFIRM.BIN,')
fields = bytearray(plain[sum_abs:sum_end]).decode().split(',')
old_sum = fields[1]
fields[1] = '%08x' % new_bin_crc
plain[sum_abs:sum_abs + len(','.join(fields))] = ','.join(fields).encode()
print('  accsy.sum CRC32: %s -> %s' % (old_sum, fields[1]))

hdr_crc = zlib.crc32(bytes(plain[0x0C:0x200])) & 0xFFFFFFFF
struct.pack_into('<I', plain, 0x08, hdr_crc)
print('  UDTRFIRM header CRC32 -> 0x%08X' % hdr_crc)

# ---- 重新打包 ----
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
outpath = os.path.join(OUTDIR, 'FirmwareData_user_AF051SF_LENS_B0202_M%02d01.dat' % VMJ)
open(outpath, 'wb').write(bytes(out))
print('\nBUILT: %s  (%d bytes)  DEND=0x%08X' % (outpath, len(out), dend_crc))

# ---- 刷机文件夹（固件 + SuppData_File 同目录）----
tmpl = r'PROJECT_ROOT/修正版_v40_CRC修复\v44_BIN内部版本号修复'
testdir = os.path.join(OUTDIR, '刷机_v%02d' % VMJ)
if os.path.exists(testdir):
    shutil.rmtree(testdir)
if os.path.isdir(tmpl):
    shutil.copytree(tmpl, testdir)
    shutil.copy2(outpath, os.path.join(testdir, 'FirmwareData_user_AF051SF_LENS_B0202_M0301.dat'))
    print('刷机目录: %s' % testdir)
    for f in sorted(os.listdir(testdir)):
        print('   %s' % f)
else:
    print('!! 模板目录不存在: %s' % tmpl)

# ---- 导出镜像副本 + 自检 ----
patched = bytes(plain[BIN_START:BIN_START + BIN_SIZE])
open(r'C:\f051re\v35_patched.bin', 'wb').write(patched)
print('\n--- 自检 ---')
print('  镜像大小 %d  CRC32 0x%08X' % (len(patched), zlib.crc32(patched) & 0xFFFFFFFF))
print('  0x0804D0A0 = %d  (期望 700)' % struct.unpack_from('<H', patched, 0x4D0A0)[0])
# 往返验证：重新解密产物
d2 = open(outpath, 'rb').read()
off2 = 8
ch2 = {}
while off2 + 8 <= len(d2):
    ln = struct.unpack_from('>I', d2, off2)[0]
    cc = d2[off2 + 4:off2 + 8].decode('latin1')
    ch2[cc] = d2[off2 + 8:off2 + 8 + ln]
    off2 += 8 + ln
    if cc == 'DEND':
        break
rt = bytearray()
fe = ch2['FDAT']
for i in range(0, len(fe), 1024):
    dec = AES.new(KEY, AES.MODE_ECB).decrypt(fe[i:i + 1024])
    sf = struct.unpack_from('<H', dec, 2)[0]
    rt += dec[4:4 + (sf & 0x7FFF)]
back = bytes(rt[BIN_START:BIN_START + BIN_SIZE])
print('  往返逐字节一致: %s' % (back == patched))
print('  往返后 0x0804D0A0 = %d' % struct.unpack_from('<H', back, 0x4D0A0)[0])
print('  改字节数(BIN内): %d' % sum(1 for i in range(BIN_SIZE) if back[i] != open(r'C:\f051re\F051_24mm_固件明文镜像_STM32.bin', 'rb').read()[i]))
