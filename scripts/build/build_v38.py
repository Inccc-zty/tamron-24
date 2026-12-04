# -*- coding: utf-8 -*-
"""
v38 —— 腾龙 F051 光圈提速：强制路径A 走固件自带的「一次到位」模式

=====================================================================
一、方向（两个方向里选了方向2）

  方向1「保持初始化快模式」= 让所有帧都走路径B(0x08037EA0 开环)
    ✗ 否决：路径选择 0x08037716 判的是【帧类型==5】，帧类型来自机身
      (0x20007EC0, USART2 下发)。强行走路径B = 替机身决定协议路径，
      状态机会对不上；且 0x08037EA0 是为开机序列设计的 6 项表解释器。

  方向2「让慢速模式变快」= 改路径A 的逼近算法 0x080378D6
    ✓ 采用：只改「模式选择」，状态机/协议/钳位/帧分派全部不动。

=====================================================================
二、依据（全部代码实证，见交接文档 AJ 节）

1. 真正的搬运工是路径A 的逼近算法 0x080378D6，由帧分派器
   0x080376C6 在 0x08034F9A 调用，写入 [0x20007A14+0x18]。

2. 该函数有【两个模式】，由 [0x2000801C+4] 选择：

   0x08037940  r0 = [r5+4]            ; r5 = 0x2000801C
   0x08037942  cmp r0, #0
   0x08037944  bne 0x080379A0         ; 非0 -> 跳过定步长段

   ; --- 慢：定步长逼近（0x0803794C~0x08037980）---
   0x0803794C  cur = u16[0x2000801C+6]
   0x0803794E  tgt = u16[0x20007EC0+6]
   0x08037950  stp = u16[0x2000801C+0xC]      ; 每趟步长基准
   0x08037952  d   = tgt - stp
   0x08037954  cmp cur, d
   0x08037956  blt 0x0803795E                 ; 还差一步以上 -> 走
   0x0803795A  r4 = cur                       ; 进了 -> 停
   0x0803795E  r4 = tgt - stp                 ; ★ 慢：每趟一个基准
   ; (另一模式分支 0x08037968~0x08037980: r4 = tgt + stp)

   ; --- 快：一次到位（0x080379A0）---
   0x080379A0  r0 = [r5+4]
   0x080379A2  cmp r0, #1
   0x080379A4  bne 0x080379AE                 ; ★★ 本版改这一条
   0x080379A6  r0 = 1
   0x080379A8  [0x20007EC0+3] = 1             ; 回报机身「已一步到位」
   0x080379AA  r0 = u16[r6+6]                 ; ★★ 直接取目标
   0x080379AC  r4 = r0                        ; ★★ r4 = tgt
   0x080379FA  r4 = uxth(r4)
   0x080379FE  pop {r1,r4,r5,r6,r7,r8,sb,pc}   ; 返回 r4

   ⇒ [0x2000801C+4]==0 -> 定步长逼近（33ms/档）
     [0x2000801C+4]==1 -> 一次到位（快）
   ★★ 一次到位的 tgt 是【原厂固件自己在模式1下就产生】的值，
      不是新发明的值。机身在模式1下本来就是按这个等回报。

=====================================================================
三、本版修改（唯一一处，2 字节等长，实际只改 1 个字节）

  BIN+0x379A4  0x080379A4  0xD103 (bne +3) -> 0xE703 (b +3)

  条件字段 0x1(NE) -> 0x7(AL)；imm8=3 不变；跳转目标仍是 0x080379AE。

=====================================================================
四、三条安全门槛

① 趟数可算：慢 N=距离/stp 趟  ->  快 1 趟。倍率=原趟数。
② 钳位由代码保证：
   - 走的是固件自带模式1的 4 条指令，不产生新值
   - 链内两重钳位仍全程生效：
       0x08033562 把窗口 [+0x28]/[+0x2A] 钳到机械限位 (0x08033610/18)
       0x0803361E 再把 [0x20007A14+0x18] 钳进该窗口
     tgt 落在窗口内（窗口就是由 tgt 算出来的），故不越界
③ 明确不影响：
   - 路径B（帧类型5，开机 0.06s 冲全开）—— 0x08037716 分支不动
   - 帧类型 0 —— 0x08037F52 不动
   - 帧分派器 0x080376C6 结构不动
   - [0x20007A14+0x34/+0x35/+0x36/+0x37] 全部不动 ★ v37 就是死在这里
   - 状态上报 0x08037800/0x08037828 不动

=====================================================================
五、与 v37（已证死）的区别

  v37  0x08035104  beq->b  强制【状态一致性标志】为真
                  => 破坏路径B 前置条件 => 开环写入被路径A 钳位污染
                     => 0x0803759C 野指针读 => HardFault => 死机
  v38  0x080379A4  bne->b  强制【模式选择】为快
                  => 走固件自带的快模式，路径B 前置条件一个都不碰
                  => v37 的死机机制结构上不可能发生

=====================================================================
六、判读

- 拨光圈明显变快、1 整档 1 声              -> 成功
- ★「极快按放预览会蠕动」消失 ★            -> 独立验证点！蠕动是多趟分步的特征，
                                              一次到位后必然消失
- 开机 0.06s 冲全开行为不变                -> 正常（路径B 未动）
- 收手后仍然准确停在目标档                 -> 正常（r4 = tgt 就是目标）
- 机身报镜头异常 / 光圈冲过档 / 不动        -> 立即回刷 回退_原厂_最后手段
- 完全无变化                                -> 说明本函数不常被走到，
                                              下一步查 [0x2000801C+4] 的写者

版本号 VMJ=37 = 0x25，机身显示 25。回退：回退_原厂_最后手段（原厂 03）。
"""
import struct, zlib, os, shutil, glob
from Crypto.Cipher import AES

KEY = bytes.fromhex('E3B0C44298FC1C149AFBF4C8996FB924')
SRC = r'PROJECT_ROOT/完整资料汇总\FirmwareData_user_AF051SF_LENS_B0202_M0301.dat'
OUTDIR = r'PROJECT_ROOT/成品_v38_全新目录'
VMJ = 37                 # 0x25 -> 机身显示 25
BIN_START = 0x1F600
BIN_SIZE = 391168

d = open(SRC, 'rb').read()
off, chunks, order = 8, {}, []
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
    sf = struct.unpack_from('<H', dec, 2)[0]
    blocks.append((dec[4:4 + (sf & 0x7FFF)], (sf & 0x8000) != 0))
    plain += dec[4:4 + (sf & 0x7FFF)]

orig = bytes(plain[BIN_START:BIN_START + BIN_SIZE])


def patch(hexoff, expect, new, label):
    o = BIN_START + hexoff
    old = bytes(plain[o:o + len(expect)])
    assert old == expect, '%s: expected %s got %s @0x%X' % (label, expect.hex(), old.hex(), hexoff)
    assert len(expect) == len(new)
    plain[o:o + len(new)] = new
    print('  0x%05X  %s -> %s   %s' % (hexoff, old.hex(' '), new.hex(' '), label))


print('patches:')
patch(0x379A4, bytes.fromhex('03D1'), bytes.fromhex('03E7'),
      '★强制一次到位模式: 0x080379A4  bne+3 -> b+3  (cond NE->AL, 目标 0x080379AE 不变)')

struct.pack_into('<I', plain, 0x20, (VMJ << 8) | 1)
plain[0x6D960:0x6D964] = ('%02d01' % VMJ).encode()
plain[0x6D206] = VMJ
plain[0x6D20B] = VMJ
print('  version -> %d (0x%02X)  机身应显示 %d' % (VMJ, VMJ, VMJ))

bin_data = bytes(plain[BIN_START:BIN_START + BIN_SIZE])
new_crc = zlib.crc32(bin_data) & 0xFFFFFFFF
sa = 0x7F200
se = plain.index(b'ACCYFIRM.BIN,', sa) + len(b'ACCYFIRM.BIN,')
f = bytearray(plain[sa:se]).decode().split(',')
f[1] = '%08x' % new_crc
plain[sa:sa + len(','.join(f))] = ','.join(f).encode()
print('  accsy.sum CRC32 -> %s' % f[1])
hc = zlib.crc32(bytes(plain[0x0C:0x200])) & 0xFFFFFFFF
struct.pack_into('<I', plain, 0x08, hc)
print('  UDTRFIRM header CRC32 -> 0x%08X' % hc)

nb, pos = [], 0
for od, il in blocks:
    nb.append((bytes(plain[pos:pos + len(od)]), il))
    pos += len(od)
nf = bytearray()
for data, il in nb:
    sz = len(data) | (0x8000 if il else 0)
    blk = struct.pack('<H', sz) + data
    blk = blk.ljust(1020, b'\xff')
    blk = struct.pack('<H', sum(struct.unpack_from('<H', blk, i)[0] for i in range(0, len(blk), 2)) & 0xFFFF) + blk
    nf += AES.new(KEY, AES.MODE_ECB).encrypt(blk)

out = bytearray(b'\x89UFU\r\n\x1a\n')
for cc, ln in order:
    if cc == 'DEND':
        continue
    out += struct.pack('>I', len(nf if cc == 'FDAT' else chunks[cc])) + cc.encode() + (nf if cc == 'FDAT' else chunks[cc])
dc = zlib.crc32(bytes(out)) & 0xFFFFFFFF
out += struct.pack('>I', 4) + b'DEND' + struct.pack('>I', dc)

os.makedirs(OUTDIR, exist_ok=True)
for s in glob.glob(os.path.join(OUTDIR, '*.dat')):
    os.remove(s)
outpath = os.path.join(OUTDIR, 'FirmwareData_user_AF051SF_LENS_B0202_M%02d01.dat' % VMJ)
open(outpath, 'wb').write(bytes(out))
print('\nBUILT: %s (%d bytes) DEND=0x%08X' % (outpath, len(out), dc))

tmpl = r'PROJECT_ROOT/回退_原厂_最后手段'
tdir = os.path.join(OUTDIR, '刷机_v38')
if os.path.exists(tdir):
    shutil.rmtree(tdir)
shutil.copytree(tmpl, tdir)
shutil.copy2(outpath, os.path.join(tdir, 'FirmwareData_user_AF051SF_LENS_B0202_M0301.dat'))
print('刷机目录: %s  (%d 个文件)' % (tdir, len(os.listdir(tdir))))
for x in sorted(os.listdir(tdir)):
    if x.endswith('.dat') or x.endswith('.exe'):
        print('   %s' % x)

patched = bytes(plain[BIN_START:BIN_START + BIN_SIZE])
open(r'C:\f051re\v38_patched.bin', 'wb').write(patched)
print('\n--- 自检 ---')
print('  镜像 CRC32 0x%08X' % (zlib.crc32(patched) & 0xFFFFFFFF))
print('  0x080379A4 = 0x%04X  %s' % (struct.unpack_from('<H', patched, 0x379A4)[0],
      'OK' if struct.unpack_from('<H', patched, 0x379A4)[0] == 0xE703 else 'WRONG'))
print('  0x08035104 = 0x%04X  %s' % (struct.unpack_from('<H', patched, 0x35104)[0],
      '未动 OK' if struct.unpack_from('<H', patched, 0x35104)[0] == 0xD002 else '★被改!'))
diff = [i for i in range(BIN_SIZE) if patched[i] != orig[i]]
print('  与原版差异 %d 字节: %s' % (len(diff), ' '.join('0x%05X' % x for x in diff)))
d2 = open(outpath, 'rb').read()
o2, c2 = 8, {}
while o2 + 8 <= len(d2):
    ln = struct.unpack_from('>I', d2, o2)[0]
    cc = d2[o2 + 4:o2 + 8].decode('latin1')
    c2[cc] = d2[o2 + 8:o2 + 8 + ln]
    o2 += 8 + ln
    if cc == 'DEND':
        break
rt = bytearray()
fe = c2['FDAT']
for i in range(0, len(fe), 1024):
    dec = AES.new(KEY, AES.MODE_ECB).decrypt(fe[i:i + 1024])
    rt += dec[4:4 + (struct.unpack_from('<H', dec, 2)[0] & 0x7FFF)]
back = bytes(rt[BIN_START:BIN_START + BIN_SIZE])
print('  往返逐字节一致: %s' % (back == patched))
