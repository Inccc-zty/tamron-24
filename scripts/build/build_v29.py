"""
v27 —— 腾龙 F051 (24mm F/2.8 Di III VXD G2) 光圈提速：消除"档间空转"

======================================================================
一、为什么 v6~v26 全部失败（本轮已证明级，不是推测）
======================================================================

1) 步进频率是编译期常量，不是运行时变量
   TIM8->ARR(0x4002102C) 全库唯一"写入"调用点 0x0802E76C 传常量 0x10002000。
   跟进的辅助函数 0x08030176:  r1 = 0x10002000>>28 = 1 (非 0)
     => 走 0x08030180 分支，只做 `bics r3,r3,0x3e00`（清位）后 b 到 0x08030198，
        跳过 0x0803019C 的 `orrs r3,r0` 赋值路。
   另一处 0x080333C0 只清 ARR 低 4 位。
   PSC 辅助 0x080301F6 的 4 个调用点传 0x10000000/0x20000000，落在保留位，空操作。
   => 马达物理速度恒定。"快慢"只可能是固件在档与档之间的停顿。

2) v23 改的是一个 3 ms 的空转
   0x0803A442 里的 20*1000*4 次 `bl 0x802E5B0`，而 0x802E5B0 = `nop; bx lr`。
   => 8 万次 NOP ≈ 3 毫秒。改它必然无效。

3) v23 / v25 改的根本不是正常拨光圈的函数
   0x0803A4DE 与 0x0803A53C 各只有 1 个调用者(0x08033B8C / 0x08033B96)，
   同一函数里成对出现 => 一次性归位/自检扫，不是正常路径。

======================================================================
二、真正的机理（fcn.080383F8，本轮完整走通）
======================================================================

0x0803840C  r0 = [r5]                    ; 状态字，非 0 表示"已在进行中"
0x08038410  bne 0x0803842E               ; => 跳过下面的参数重算
0x08038412  r1 = 0x20007FD8
0x08038416  r0 = [r1+0x0C]               ; ★★ 本版要改的就是这一行
0x08038418  cmp r0, 0
0x0803841A  bne 0x08038420
0x0803841C  movs r0, 0                   ; 字节==0      -> A = 0
0x0803841E  b 0x0803842C
0x08038420  ldrb r0, [r1, 0xc]
0x08038422  cmp r0, 0x81
0x08038424  bge 0x0803842A
0x08038426  movs r0, 1                   ; 1..0x80      -> A = 1
0x08038428  b 0x0803842C
0x0803842A  movs r0, 2                   ; >=0x81       -> A = 2
0x0803842C  strh r0, [r5, 0x38]          ; A = 档间空转趟数

--- A != 0 的趟 ---
0x0803845E  r0 = [r5+0x2E] ; 位置 = 原点 ± Δ     (试探性一小步, Δ = 1/3 档)
0x08038484  A--
0x0803848A  b 0x080384AA                 ; ★ 跳过提交 -> 本趟不产生任何步进

--- A == 0 的趟 ---
0x0803848C  r0 = [r5+0x36]               ; B
0x08038490  beq 0x0803849C
0x08038492  strh r1, [r6]                ; ★ 真正下发：位置 = 表查目标
0x08038498  B--

=> A 就是"档与档之间空转几趟"。
   开机自检不走收命令路径 -> [0x20007FD8+0x0C] 保持 0 -> A=0 -> 档档相连
      -> "跟闪电一样"
   机身下发第一条命令后该字节非 0 -> A=1 -> "喀喀喀"
   尼康与索尼表现一致，正因为两家都设成同一档"正常模式"，与协议栈无关。

★ 用户听感实测完全吻合（决定性）：
   f/2.8 -> f/3.2 (1/3 档) = 1 声
   f/5.6 -> f/8   (1 档)   = 3 声      严格线性，Δ = 1/3 档

======================================================================
三、本版修改（唯一一处，2 字节等长替换）
======================================================================

BIN+0x38416   0x08038416  ldrb r0, [r1, 0xc]  (087b)  ->  movs r0, 0  (0020)

效果：[0x20007FD8+0x0C] 读出恒为 0 -> 0x08038418 的 cmp 恒命中
      -> 0x0803841C 的 `movs r0,0` 执行 -> A 恒为 0

安全性论证（这是本版敢刷的依据）：
  A=1 时第二趟执行的 `strh r1, [r6]` 写入的是【和 A=0 完全相同的表查目标】。
  中间那一趟写的 `原点 ± Δ` 只是一个试探点，不是最终目标。
  => A=0 只是跳过这次试探；目标位置、下发内容、钳位逻辑一个字都不改。
  => 光圈不会停错档。

补充说明：
  0x08038410 的 `bne 0x0803842E` 使本补丁只在 [r5]==0（新一段移动开始）时生效，
  正是所需语义，不会破坏进行中的移动状态。
  B([r5+0x36]) 的计算 (0x0803842E~0x08038448) 与 A 无关，行为完全不变。

======================================================================
四、判读结果
======================================================================
- 明显变快、"喀喀喀"变成连续"唰"  -> 成功，收工
- 略有变快（不到 2 倍）             -> 成功但增益有限，说明停顿占比不高；
                                       下一步把 Δ=[r5+0x2E] 加倍（1/3 档 -> 2/3 档）可再砍一半声数
- 无变化                            -> 说明声源不是这个空转（但机理已证明，需重新定位）
- 光圈停错档 / 报错                 -> 立刻断电，回刷官方 Ver.03

版本号 VMJ=27 = 0x1B，机身会显示 1B。
"""
import struct, zlib, os, shutil
from Crypto.Cipher import AES

KEY = bytes.fromhex('E3B0C44298FC1C149AFBF4C8996FB924')
SRC = r'PROJECT_ROOT/完整资料汇总\FirmwareData_user_AF051SF_LENS_B0202_M0301.dat'
OUTDIR = r'PROJECT_ROOT/完整资料汇总\成品_v29'
VMJ = 29                 # 0x1D -> 机身显示 1D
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

struct.pack_into('<I', plain, 0x20, (VMJ << 8) | 1)
plain[0x6D960:0x6D964] = f'{VMJ:02d}01'.encode()
plain[0x6D206] = VMJ
plain[0x6D20B] = VMJ
print(f'version -> {VMJ}.01 (0x{VMJ:02X})  机身应显示 {VMJ:02X}')


def patch(hexoff, expect, new, label):
    o = BIN_START + hexoff
    old = bytes(plain[o:o + len(expect)])
    assert old == expect, f'{label}: expected {expect.hex()} got {old.hex()} @0x{hexoff:X}'
    assert len(expect) == len(new), '必须等长替换'
    plain[o:o + len(new)] = new
    print(f'  0x{hexoff:05X}  {old.hex(" ")} -> {new.hex(" ")}   {label}')


print('patches:')
# 光圈逼近步距 Δ：标定表 F051 +0x7A = 66 -> 264 (x4)
# 读取点全库唯一：0x08034E00  ldrh.w r2, [r0, 0x7a]  -> [0x20007A14+0x2E]
# 消费点全库唯一：0x08037A38  ldrh r1, [r0, 0x2e]     -> [0x2000801C+0x0C] = Δ
for _a, _why in ((0x49604, '状态 4->5 等待节拍'),
                 (0x49644, '状态 6/7->8 等待节拍'),
                 (0x496E2, '状态 ->0xA/0xB 等待节拍')):
    patch(_a, bytes.fromhex('3220'), bytes.fromhex('0820'),
          '光圈状态机超时节拍 50 -> 8  (%s)' % _why)

bin_data = bytes(plain[BIN_START:BIN_START + BIN_SIZE])
new_bin_crc = zlib.crc32(bin_data) & 0xFFFFFFFF
sum_abs = 0x7F200
sum_end = plain.index(b'ACCYFIRM.BIN,', sum_abs) + len(b'ACCYFIRM.BIN,')
fields = bytearray(plain[sum_abs:sum_end]).decode().split(',')
fields[1] = f'{new_bin_crc:08x}'
plain[sum_abs:sum_abs + len(','.join(fields))] = ','.join(fields).encode()
print(f'accsy.sum CRC32 -> {fields[1]}')

hdr_crc = zlib.crc32(bytes(plain[0x0C:0x200])) & 0xFFFFFFFF
struct.pack_into('<I', plain, 0x08, hdr_crc)
print(f'UDTRFIRM header CRC32 -> {hdr_crc:08x}')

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
print(f'\nBUILT: {outpath}  ({len(out)} bytes)  DEND={dend_crc:08X}')

tmpl = r'PROJECT_ROOT/修正版_v40_CRC修复\v44_BIN内部版本号修复'
if os.path.isdir(tmpl):
    testdir = os.path.join(OUTDIR, f'刷机_v{VMJ:02d}')
    if os.path.exists(testdir):
        shutil.rmtree(testdir)
    shutil.copytree(tmpl, testdir)
    shutil.copy2(outpath, os.path.join(testdir, 'FirmwareData_user_AF051SF_LENS_B0202_M0301.dat'))
    print(f'刷机目录: {testdir}')

open(r'C:\f051re\v29_patched.bin', 'wb').write(bytes(plain[BIN_START:BIN_START + BIN_SIZE]))
print('已导出 C:\\f051re\\v29_patched.bin')
