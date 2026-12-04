# -*- coding: utf-8 -*-
"""
v39-原厂恢复包 —— ★ 纯净原厂固件内容，只改版本号
=====================================================================
目的：救援。镜头现在是 v37 死机状态，需要一个能写进去的包。

设计原则：**内容一个字都不改，只换版本号。**
  - 代码 0 字节改动 => 不可能引入任何逻辑问题
  - 版本号 26 (0x1A) > 当前的 24 => 绕开「不允许降版/同版」类检查
  - 26 这个号从未被刷过 => 与所有历史版本可区分

对比 v38：v38 有 1 个代码字节改动，是实验；本包 0 个改动，是纯救援。
=====================================================================
"""
import struct, zlib, os, shutil, glob
from Crypto.Cipher import AES

KEY = bytes.fromhex('E3B0C44298FC1C149AFBF4C8996FB924')
SRC = r'PROJECT_ROOT/完整资料汇总\FirmwareData_user_AF051SF_LENS_B0202_M0301.dat'
OUTDIR = r'PROJECT_ROOT/救援包_原厂内容_新版本号'
VMJ = 26                 # 0x1A -> 机身显示 26（高于砖机状态的 24）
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

stock = bytes(plain[BIN_START:BIN_START + BIN_SIZE])
print('stock image CRC32 0x%08X' % (zlib.crc32(stock) & 0xFFFFFFFF))

# ---- 只改版本号，不碰任何代码 ----
struct.pack_into('<I', plain, 0x20, (VMJ << 8) | 1)
plain[0x6D960:0x6D964] = ('%02d01' % VMJ).encode()
plain[0x6D206] = VMJ
plain[0x6D20B] = VMJ
print('version bytes -> %d (0x%02X)   机身应显示 %d' % (VMJ, VMJ, VMJ))

bin_data = bytes(plain[BIN_START:BIN_START + BIN_SIZE])
nc = zlib.crc32(bin_data) & 0xFFFFFFFF
sa = 0x7F200
se = plain.index(b'ACCYFIRM.BIN,', sa) + len(b'ACCYFIRM.BIN,')
f = bytearray(plain[sa:se]).decode().split(',')
print('accsy.sum CRC32: %s -> %08x' % (f[1], nc))
f[1] = '%08x' % nc
plain[sa:sa + len(','.join(f))] = ','.join(f).encode()
hc = zlib.crc32(bytes(plain[0x0C:0x200])) & 0xFFFFFFFF
struct.pack_into('<I', plain, 0x08, hc)
print('UDTRFIRM header CRC32 -> 0x%08X' % hc)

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
    data = nf if cc == 'FDAT' else chunks[cc]
    out += struct.pack('>I', len(data)) + cc.encode() + data
dc = zlib.crc32(bytes(out)) & 0xFFFFFFFF
out += struct.pack('>I', 4) + b'DEND' + struct.pack('>I', dc)

os.makedirs(OUTDIR, exist_ok=True)
for s in glob.glob(os.path.join(OUTDIR, '*.dat')):
    os.remove(s)
outpath = os.path.join(OUTDIR, 'FirmwareData_user_AF051SF_LENS_B0202_M%02d01.dat' % VMJ)
open(outpath, 'wb').write(bytes(out))
print('\nBUILT: %s\n  size %d  DEND=0x%08X' % (outpath, len(out), dc))

tdir = os.path.join(OUTDIR, '刷机_救援')
if os.path.exists(tdir):
    shutil.rmtree(tdir)
shutil.copytree(r'PROJECT_ROOT/回退_原厂_最后手段', tdir)
# 目录里只放这一个固件，删掉模板自带的旧 dat
os.remove(os.path.join(tdir, 'FirmwareData_user_AF051SF_LENS_B0202_M0301.dat'))
shutil.copy2(outpath, os.path.join(tdir, 'FirmwareData_user_AF051SF_LENS_B0202_M0301.dat'))
print('刷机目录: %s  (%d files)' % (tdir, len(os.listdir(tdir))))

# ---------------- 核验 ----------------
new = bytes(plain[BIN_START:BIN_START + BIN_SIZE])
diff = [i for i in range(BIN_SIZE) if new[i] != stock[i]]
code = [x for x in diff if x not in (0x4DC06, 0x4DC0B, 0x4E360, 0x4E361)]
print('\n--- 核验 ---')
print('  与原厂差异 %d 字节: %s' % (len(diff), ' '.join('0x%05X' % x for x in diff)))
print('  ★ 代码改动 %d 字节  %s' % (len(code), 'OK 纯救援包，无任何逻辑改动' if not code else code))
print('  显示版本 %d (0x%02X)' % (new[0x4DC06], new[0x4DC06]))
print('  版本串 %r' % new[0x4E360:0x4E364].decode('latin1'))
print('  镜像 CRC 0x%08X' % (zlib.crc32(new) & 0xFFFFFFFF))
print('  补丁点 0x080379A4 = 0x%04X (原厂值 0xD103) %s'
      % (struct.unpack_from('<H', new, 0x379A4)[0],
         'OK' if struct.unpack_from('<H', new, 0x379A4)[0] == 0xD103 else 'WRONG'))
print('  v37点  0x08035104 = 0x%04X (原厂值 0xD002) %s'
      % (struct.unpack_from('<H', new, 0x35104)[0],
         'OK' if struct.unpack_from('<H', new, 0x35104)[0] == 0xD002 else 'WRONG'))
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
print('  往返逐字节一致: %s' % (back == new))
print('  刷机目录 .dat: %s' % [x for x in os.listdir(tdir) if x.endswith('.dat')])
