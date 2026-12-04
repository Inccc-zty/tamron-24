"""
v25 —— 腾龙 F051 (24mm F/2.8 Di III VXD G2) 光圈提速：光圈单步 512 -> 2048（4 倍）

=== 先更正 v25 之前的一个错误推论 ===
我曾说"开机快扫 0x3000=12288 计数 vs 正常 0x200=512，快 24~56 倍"——**这是错的**。
那比的是**单步距离**，不是速度。同一速率下走 24 倍远的行程当然要 24 倍时间，
推不出"快 24 倍"。用户驳回该数字是对的，此处正式作废。

=== 正确的依据 ===
1) **步进定时器只配置一次，速率是硬件固定的**
   0x0802E76A: ldr r0, [=0x10002000]   ; 硬编码常量
   0x0802E76C: bl 0x08030176           ; 全固件唯一调用点，写 TIM8_ARR1
   ⇒ 运行期脉冲速率不变。

2) **既然速率固定，速度就只由"软件每一���走多远"决定**
   步距大 → 需要的步数少 → 总时间短 = 快。

3) **固件自己给对焦用的速度范围正好是 6~7 倍（用户实测验证）**
   0x0803A678: 慢档 v/6 封顶 5
              快档 v    封顶 35     ← 35/5 = 7 倍
   v24 实测把对焦从快档打到慢档，用户反馈"慢了好几倍"
   ⇒ **7 倍步距变化 ≈ 好几倍速度变化，这是用户亲手量过的换算关系。**

4) **光圈侧对应的步距常数就在 0x0803A4DE**
   0x0803A4DE: r7 = 0x20007A14          ; 光圈状态（+0x20 由 0x34DBA 写 15027 = 全开端点）
   0x0803A4F8: ldrh r1, [r7, 0x20]
   0x0803A4FA: subs.w r1, r1, #0x200     ; 收方向：每次走 512
   0x0803A51A: ldrh r1, [r7, 0x22]
   0x0803A51C: adds.w r1, r1, #0x200     ; 开方向：每次走 512
   **21+ 次尝试中没有任何一次改过这个 0x200。**
   （v6 改的 0x3329E 是另一个 0x100 字段，不是这里。）

=== 本版修改（4 倍，在固件自己验证过的 6~7 倍范围内）===
0x3A4FA  b1f50071 -> b1f50061   subs.w r1,r1,#0x200 -> #0x800
0x3A51C  11f50071 -> 11f50061   adds.w r1,r1,#0x200 -> #0x800
        等长替换，每处只改 1 个字节（0x71 -> 0x61），分支位移零影响。
        若 4 倍有效但不够，可再调到 6 倍（0xC00，编码 b1f54061）。

=== 判读 ===
- 明显变快且每档光圈位置准确 -> 成功，可继续往上试 6 倍 / 7 倍
- 变快但某档光圈位置不准       -> 步距过大导致失步，请立刻断电并回刷官方 Ver.03
- 完全无变化                 -> 说明 0x0803A4DE 不在正常拨光圈路径上（见下方风险）

=== 尚未验证的风险（必须说清楚）===
我至今**没有找到 0x0803A4DE 在正常拨光圈时被调用的直接证据**。
它的唯一调用点是 E-mount opcode 0x19（0x08033B8C），而 opcode 0x19 是否就是
"正常拨光圈"尚未从协议层面证实。本补丁是基于"定时器速率固定 ⇒ 速度由步距决定"
这一推理链的必然推论，但推理链的最后一环（这条路径确实被走到）未闭环。

版本号 VMJ=25 = 0x19，机身会显示 19。
"""
import struct, zlib, os, shutil
from Crypto.Cipher import AES

KEY = bytes.fromhex('E3B0C44298FC1C149AFBF4C8996FB924')
SRC = r'PROJECT_ROOT/完整资料汇总\FirmwareData_user_AF051SF_LENS_B0202_M0301.dat'
OUTDIR = r'PROJECT_ROOT/完整资料汇总\成品_v25'
VMJ = 25                 # 0x19 -> 机身显示 19
MULT = 4                 # 512 -> 2048
BIN_START = 0x1F600
BIN_SIZE = 391168

# 0x200 -> 0x800 是 0x71 -> 0x61（imm 的 bit4 位置）；0xC00 对应 0x71 -> 0x61 的另一种排布
# 已用 rasm2 双向校验：b1f50071 <=> subs.w r1,r1,#0x200 ; b1f50061 <=> #0x800
PATCHES = [
    (0x3A4FA, 'b1f50071', 'b1f50061', '光圈单步(收) 0x200 -> 0x800  4x'),
    (0x3A51C, '11f50071', '11f50061', '光圈单步(开) 0x200 -> 0x800  4x'),
]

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

print('patches:')
for hexoff, oldh, newh, label in PATCHES:
    o = BIN_START + hexoff
    old = bytes(plain[o:o + 4])
    exp = bytes.fromhex(oldh)
    assert old == exp, f'0x{hexoff:X}: expected {oldh} got {old.hex()}'
    plain[o:o + 4] = bytes.fromhex(newh)
    print(f'  0x{hexoff:05X}  {old.hex(" ")} -> {newh}   {label}')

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

open(r'C:\f051re\v25_patched.bin', 'wb').write(bytes(plain[BIN_START:BIN_START + BIN_SIZE]))
print('已导出 C:\\f051re\\v25_patched.bin')
