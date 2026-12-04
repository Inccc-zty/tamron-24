"""
v23 —— 腾龙 F051 (24mm F/2.8 Di III VXD G2) 光圈提速（激进版）

思路转变：v5-v22 一直在调"速度参数"，全部无效。v23 改为消除固件自身在
正常拨光圈路径上的**冗余握手往返**。

=== 已确认的事实 ===
1. 固件确实能刷进去：VMJ 写进固件是字节 0xNN，机身按十六进制显示
   （VMJ=22=0x16 显示 "16"，VMJ=24=0x18 应显示 "18"）。这是免费的安装验证通道。
2. 0x0803A844 下发的 14 字节命令里 +0xA=0x100、+0xC=0x40，与开机自检 0x0803B6C8
   **完全一致** => 这两个字段不可能是快慢之分。v6/v10/v12/v19/v21 全部打偏。
   开机快扫 3 帧 / 正常拨光圈 2x r4 帧（最大 48）才是唯一差别。
3. [0x20006DD4+0x154] 经 0x08036C68 写入 TIM1->CCR1/CCR2。v22 强制成 999 无任何变化
   => CCR 不是光圈速率（步进频率由 PSC/ARR 决定，且 0x08033286 处 ARR=1 会钳位）。
   本版不再改它。
4. 跨 8 个腾龙固件比对：F050 与 F051 的光圈马达核心代码逐字节完全相同
   (0x2DF5C/0x33320/0x36300/0x39B00/0x3A310/0x3A442/0x3A4DE/0x3A53C/0x3A72C-880/
    0x3A8B6/0x3AB00/0x3B600/0x33A8E 差异全为 0)，唯一不同的 0x4A252-0x4ACA0
   只是函数头差 2 字节、速度常量 0x3E8/0x12C0 相同
   => 光圈速度是运行时从 flash 标定表加载的数据，不在代码里。

=== 本版针对的瓶颈 ===
0x0803A53C 正常拨光圈循环 (0x0803A5FA-0x0803A624):

    r5 = 0
    while (r5 < r4):                 r4 = 需要走的档位数，最大 20
        发位置 [0x20007A14+0x24]  -> 0x0803A442 节流握手
        发位置 [0x20007A14+0x26]  -> 0x0803A442 节流握手
        r5++

循环体内只有两个固定地址，**没有任何索引推进**，所以第 2..r4 轮发送的位置与第 1 轮
完全相同，是纯粹重复下发。每一轮都要付一次完整往返：

    0x08037E48 入队
      -> 0x0803A442: 等 [0x20006DD4+0x149] 归零（上一动完成）
                    -> 等 [0x20006DD4+0x149] 置位（本次启动）
                    -> 20 x 1000 x 4 次 bl 0x802E5B0 (nop;bx lr) 纯空转
                    -> 再来一遍同样的 20 x 1000 x 4

f/2.8 -> f/16 约 r4=24，即最多 48 次冗余握手、每轮约 8ms 纯空转 x 2 段。
光圈叶片第一轮就已经到位，后面全在等。

=== 修改点（BIN 偏移 = 地址 - 0x08000000）===
0x3A622  adds r5,r5,1 / b 0x0803A5FA  ->  b 0x0803A626 / nop
        循环体第一次执行完就直接退出，任何 r4>=1 都只发一对位置。
        r4==0 时循环体本来就不执行，语义完全不变。
        目标光圈位置不受影响（发的是同一对地址）。
0x3A44A  cmp r0,#0x14 -> cmp r0,#0      节流空转 20 次 -> 0 次（完全去掉）
0x3A4A6  cmp r0,#0x14 -> cmp r0,#0      同上
        注意：0x0803A442 里两段空转之后的两个同步等待（等电机空闲 -> 等电机启动）
        **完全保留不动**，所以不会失步、不会跳档，只是去掉纯软件等待。

本版 = 循环只跑一次 + 节流空转直接归零（激进版）

如何判读结果：
  * 有效        => "软件冗余"就是瓶颈，收工
  * 仍无效      => 瓶颈在电机驱动 IC 或机身命令节奏，MCU 侧再改也无用，
                   应转向 SWD 直刷，或改机身/转接环侧
  * 光圈停错档  => 机身确实依赖那 48 次重复下发做位置确认，立刻断电并回刷官方 Ver.03

版本号 VMJ=23 = 0x17，机身会显示 17（按十六进制读，与 v22 显示 16 同理）。
注意：镜头写入后需要更高版本号才能再次写入，本版必须比已装的 22 高。
"""
import struct, zlib, os, shutil
from Crypto.Cipher import AES

KEY = bytes.fromhex('E3B0C44298FC1C149AFBF4C8996FB924')
SRC = r'PROJECT_ROOT/完整资料汇总\FirmwareData_user_AF051SF_LENS_B0202_M0301.dat'
OUTDIR = r'PROJECT_ROOT/完整资料汇总\成品_v23'
VMJ = 23                 # 0x17 -> 机身显示 17
THROTTLE = 0x00          # 节流空转外层循环上限（原 0x14 = 20）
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

# 版本号三处
struct.pack_into('<I', plain, 0x20, (VMJ << 8) | 1)
plain[0x6D960:0x6D964] = f'{VMJ:02d}01'.encode()
plain[0x6D206] = VMJ
plain[0x6D20B] = VMJ
print(f'version -> {VMJ}.01 (0x{VMJ:02X})  机身应显示 {VMJ:02X}')


def patch(hexoff, expect, new, label):
    o = BIN_START + hexoff
    old = bytes(plain[o:o + len(expect)])
    assert old == expect, f'{label}: expected {expect.hex()} got {old.hex()} @0x{hexoff:X}'
    plain[o:o + len(new)] = new
    print(f'  0x{hexoff:05X}  {old.hex(" ")} -> {new.hex(" ")}   {label}')


print('patches:')
# b 0x0803A626 (offset 0) = 0xE000 -> LE "00 e0" ; 后跟 nop = 0xBF00 -> LE "00 bf"
patch(0x3A622, bytes.fromhex('6d1ce9e7'), bytes.fromhex('00e000bf'), '循环只执行一次')
patch(0x3A44A, bytes.fromhex('1428'), bytes([THROTTLE, 0x28]), f'节流 #1 -> {THROTTLE}')
patch(0x3A4A6, bytes.fromhex('1428'), bytes([THROTTLE, 0x28]), f'节流 #2 -> {THROTTLE}')

# 三层 CRC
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

open(r'C:\f051re\v23_patched.bin', 'wb').write(bytes(plain[BIN_START:BIN_START + BIN_SIZE]))
print('已导出 C:\\f051re\\v23_patched.bin (供 radare2 复核)')
