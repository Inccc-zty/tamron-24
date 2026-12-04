# -*- coding: utf-8 -*-
"""
v37 —— 腾龙 F051 光圈提速：★解除「慢速锁」，永久走开机那种快通道

=====================================================================
一、依据（全部有代码依据，见交接文档 AG 节）

0. 帧类型 1~4（正常拨光圈）进入 0x080378D6 逼近路径；帧类型 5 进入
   0x08037EA0 开环一次到位（开机 0.06s 冲到全开就是这一路）。
   正常逼近路径每一趟先调 0x080350DA（= 光圈链 0x08034F78 的第 1 条指令）。

1. 0x080350DA 每趟开头无条件置「快通道使能」：
   0x080350F2  movs r0, #1
   0x080350F4  strb.w r0, [r2, #0x35]      ★ r2 = 0x20007A14

2. 唯一的清除点就是「慢速锁」[0x20007A14+0x37]：
   0x080350FE  ldrb.w r0, [r2, #0x37]
   0x08035102  cmp r0, #0
   0x08035104  beq  0x0803510C              ★★ 本版改这一条
   0x08035106  movs r0, #0
   0x08035108  strb.w r0, [r2, #0x35]      ★ +0x35 = 0 => 慢

3. [+0x35] 就是 0x0803361E（唯一的位置搬运工）唯一的推进许可：
   0x08033632  ldrb.w r0, [r3, #0x35]
   0x08033636  cmp r0, #0
   0x08033638  beq  0x08033646              ; ==0 -> r4 保持 = [+0x18] 不动
   0x0803363A  cmp ip, r4                   ; !=0 -> 钳位到 [+0x28]/[+0x2A]
   0x0803363E  mov r4, ip
   0x08033640  cmp r4, lr
   0x08033644  mov r4, lr
   ...
   0x080336DA  str r4, [r3, #0x18]          ★ 写回新位置

   ⇒ [+0x35]==0 时本函数对位置是彻底的空操作；==1 时把位置钳到目标窗内。

4. 慢速锁的来源与锁存性（解释「3~4 秒后永久变慢」）：
   0x080337AA  bl 0x0802DFF4     ; 查设备5 参数2
   0x080337AE  cmp r0, #1
   0x080337B2  ... 0x080337B8 [0x20007A14+0x36] = 1
              0x080337BE         [0x20007A14+0x37] = 1   ★ 置慢速锁
   清除点 0x08033B2C 一带按 r6 分支清 0x08033B38 / 0x08033B50
   ⇒ 是锁存标志，一旦置位就「永久变慢」。

5. 量化自洽（说明本版预期）：
   档位表 0x0804DC50（15 段 × 2×u16，Flash 纯数据）相邻档间距
     f/3.2→3.5 = 908, 3.5→4 = 909, 4→4.5 = 909, 4.5→5 = 908, 5→5.6 = 915
   每趟推进 = 目标窗宽度 = calib[0x0C]（0x080335C0）+ 微调
   趟数/整档 = 908 / 每趟推进 ≈ 3.2  ⇒ 与用户实测「1 整档 = 3 声」吻合
   解除慢速锁后 0x0803361E 每趟都把位置钳到目标窗 ⇒ 趟数塌到 1 ⇒ 约快 3 倍

=====================================================================
二、本版修改（唯一一处，2 字节等长替换，只动 1 个字节）

  BIN+0x35104  0x08035104  0xD002 (beq +2) -> 0xE702 (b +2)

  cond 字段 0x0(EQ) -> 0x7(AL)，imm8 不变，跳转目标仍是 0x0803510C。
  效果：[+0x35] 再也不会被清 0 ⇒ 快通道永久使能。

=====================================================================
三、安全性（逐条自查）

- 不会过冲：0x0803361E 的快分支是 clamp(cur, [+0x28], [+0x2A])，
  而 [+0x28]/[+0x2A] 由 0x08033562 从档位表目标 ±calib 算出并已二次钳位
  （0x080336AA~0x080336B4）。位置只能落在目标窗内，不可能冲过目标。
- 不会跑飞：目标窗还与 [+0x20]/[+0x22] 的绝对上下限再钳一次
  （0x0803368E~0x080336B4，依赖 [+0x34]，同样由 0x080350FA 置 1）。
- 等价于开机状态：本补丁让 [+0x35] 恒为 1，而这正是开机那一段
  「0.06s 冲到全开」时的取值。硬件已实测承受过该状态。
- 只影响帧类型 1~4 的正常逼近路径：帧类型 5（开环快路）在
  0x08037760 自行清 [+0x35]，不走本函数；帧类型 0 在 0x08037746 清。
- 可逆：单字节改回 0x00 即恢复原状。

=====================================================================
四、判读

- 明显变快（约 3 倍，1 整档 1 声）      -> 成功，靶子正确
- 只在正常拨光圈变快、开机不变          -> 成功，定位准确
- 变快但有顿挫/停错档                  -> 机械跟不上，可减小力度
- ★ 完全无变化 ★                        -> 【高价值阴性】说明用户实测的
                                           33ms/档 不走 0x0803361E 这条路，
                                           搬运工另有其人；下一个查
                                           0x0803782E（慢速锁的第 2 个消费者）
- 光圈不动/异常/报错                    -> 立即回刷 v32

版本号 VMJ=37 = 0x25，机身会显示 25。回退基线：v32。
"""
import struct, zlib, os, shutil
from Crypto.Cipher import AES

KEY = bytes.fromhex('E3B0C44298FC1C149AFBF4C8996FB924')
SRC = r'PROJECT_ROOT/完整资料汇总\FirmwareData_user_AF051SF_LENS_B0202_M0301.dat'
OUTDIR = r'PROJECT_ROOT/完整资料汇总\成品_v37'
VMJ = 36                 # 0x24 -> 机身显示 24（从当前 23 只跨一格）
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

orig = bytes(plain[BIN_START:BIN_START + BIN_SIZE])


def patch(hexoff, expect, new, label):
    o = BIN_START + hexoff
    old = bytes(plain[o:o + len(expect)])
    assert old == expect, '%s: expected %s got %s @0x%X' % (label, expect.hex(), old.hex(), hexoff)
    assert len(expect) == len(new), '必须等长替换'
    plain[o:o + len(new)] = new
    print('  0x%05X  %s -> %s   %s' % (hexoff, old.hex(' '), new.hex(' '), label))


# ---- 补丁：唯一一处 ----
print('patches:')
patch(0x35104, bytes.fromhex('02D0'), bytes.fromhex('02E7'),
      '★解除慢速锁: 0x08035104  beq+2 -> b+2  (cond EQ->AL, 目标不变)')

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
# 清掉本目录里旧版本号的残留 .dat，避免拿错文件
import glob
for stale in glob.glob(os.path.join(OUTDIR, 'FirmwareData_user_AF051SF_LENS_B0202_M*.dat')):
    os.remove(stale)
    print('  清理旧产物: %s' % os.path.basename(stale))
outpath = os.path.join(OUTDIR, 'FirmwareData_user_AF051SF_LENS_B0202_M%02d01.dat' % VMJ)
open(outpath, 'wb').write(bytes(out))
print('\nBUILT: %s  (%d bytes)  DEND=0x%08X' % (outpath, len(out), dend_crc))

# ---- 刷机文件夹（固件 + 软件同目录）----
tmpl = r'PROJECT_ROOT/修正版_v40_CRC修复\v44_BIN内部版本号修复'
# ★ 目录名固定用补丁版本号 37，不跟随 VMJ（机身显示号），否则改版本号会留下旧目录
testdir = os.path.join(OUTDIR, '刷机_v37')
if os.path.exists(testdir):
    shutil.rmtree(testdir)
if os.path.isdir(tmpl):
    shutil.copytree(tmpl, testdir)
    # 与 v35/v36 一致：覆盖 M0301 名字，目录里只保留一个固件 .dat
    shutil.copy2(outpath, os.path.join(testdir, 'FirmwareData_user_AF051SF_LENS_B0202_M0301.dat'))
    stale = os.path.join(testdir, 'FirmwareData_user_AF051SF_LENS_B0202_M%02d01.dat' % VMJ)
    if os.path.exists(stale):
        os.remove(stale)
    print('刷机目录: %s' % testdir)
    for f in sorted(os.listdir(testdir)):
        print('   %s' % f)
else:
    print('!! 模板目录不存在: %s' % tmpl)

# ---- 导出镜像副本 + 自检 ----
patched = bytes(plain[BIN_START:BIN_START + BIN_SIZE])
open(r'C:\f051re\v37_patched.bin', 'wb').write(patched)
print('\n--- 自检 ---')
print('  镜像大小 %d  CRC32 0x%08X' % (len(patched), zlib.crc32(patched) & 0xFFFFFFFF))
print('  0x08035104 半字 = 0x%04X  (期望 0xE702, 即 b +2)' % struct.unpack_from('<H', patched, 0x35104)[0])
diff = [i for i in range(BIN_SIZE) if patched[i] != orig[i]]
print('  与原版不同的字节数: %d' % len(diff))
print('  差异偏移: %s' % ' '.join('0x%X' % x for x in diff))
# 往返验证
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
print('  往返后 0x08035104 = 0x%04X' % struct.unpack_from('<H', back, 0x35104)[0])
