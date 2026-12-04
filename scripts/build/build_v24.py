"""
v24 —— 腾龙 F051 (24mm F/2.8 Di III VXD G2) 光圈提速：强制常驻快速模式

=== 依据（全部来自本轮 radare2 静态复核）===

1) 用户观察（决定性）
   - 正常收缩：**能听到"喀喀喀"** -> 步距粗、步进频率低，每一步都听得见
   - 开机收缩：**"跟闪电一样，看不出来"** -> 步距细 + 频率高，每一步来不及被听见
   若是"只细分不变频率"，应该听到**更多**咔哒声；实际开机听不见
   => 开机的快是**频率真的更高**，而细分同步变细。

2) 步进定时器只在初始化时配置一次，不是快慢来源
   0x0802E76A: ldr r0, [=0x10002000]  ; 硬编码常量
   0x0802E76C: bl 0x08030176           ; 唯一调用点
   0x08030176: 写 TIM8_ARR1(0x4002102C)
   => 定时器周期运行时不变。差别在软件"每步走多少"。

3) 那个量就是 [0x20006DD4+0xBC]
   0x08036D2E: r1 = [r2+0x128]      ; 总距离
   0x08036D32: r3 = [r2+0xBC]       ; ★ 每步走多少
   0x08036D36: r1 = r1 / r3         ; 需要多少步
   0x08036D3A: [r2+0x124] = r1
   0x08036D56: [r2+0x138] = [r2+0xBC]

4) 快速模式唯一改变的就是它
   0x0803A678: if ([0x20006DD4+0x10] == 1) { v = v/6; cap 5 }   ; 快速
               else                                        { cap 0x23=35 } ; 正常
   0x08039D64: [0x20006DD4+0xBC] = v
   快速模式标志 [0x20006DD4+0x10] 的唯一写入者是 0x08036F48，
   而 0x08036F48(1) 只在开机初始化 0x0803B29E(E-mount opcode 0x07)
   经 0x0803B38E -> 0x0803AAEC -> 0x0803AB00 -> bl 0x8036F48(1) 被调用。
   => 这就是"进入快速状态 / 退出快速状态"在固件里的实现。

=== 本版修改 ===
BIN+0x3A68C  0x0803A68C  cmp r1, #1  ->  movs r1, #0
           0x0803A68E 的 `bne 0x803a6ac` 因此恒不成立，
           0x0803A690 的快速分支（v/6、封顶 5）无条件执行，
           并在 0x0803A6C2 与正常分支干净汇合，结构零影响。

安全性：cap 5 这个值固件自己在每次开机都在用（0x0803AB00 路径），
不是新引入的数值。开机路径语义完全不变（快速模式下也走快速分支）。

=== 如何判读结果 ===
- 明显变快 -> 成功，收工
- 变慢但更安静/更平滑 -> 说明 +0xBC 是步距而非时间，符号搞反了；
  下一步需要同时提高步进频率（TIM8 侧），而不是只动 +0xBC
- 光圈停错档/报错 -> 立刻断电，回刷官方 Ver.03

版本号 VMJ=24 = 0x18，机身会显示 18。
"""
import struct, zlib, os, shutil
from Crypto.Cipher import AES

KEY = bytes.fromhex('E3B0C44298FC1C149AFBF4C8996FB924')
SRC = r'PROJECT_ROOT/完整资料汇总\FirmwareData_user_AF051SF_LENS_B0202_M0301.dat'
OUTDIR = r'PROJECT_ROOT/完整资料汇总\成品_v24'
VMJ = 24                 # 0x18 -> 机身显示 18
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
    plain[o:o + len(new)] = new
    print(f'  0x{hexoff:05X}  {old.hex(" ")} -> {new.hex(" ")}   {label}')


print('patches:')
# cmp r1, #1  (0x2901 -> LE 01 29)  ->  movs r1, #0  (0x2100 -> LE 00 21)
patch(0x3A68C, bytes.fromhex('0129'), bytes.fromhex('0021'), '强制常驻快速模式')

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

open(r'C:\f051re\v24_patched.bin', 'wb').write(bytes(plain[BIN_START:BIN_START + BIN_SIZE]))
print('已导出 C:\\f051re\\v24_patched.bin')
