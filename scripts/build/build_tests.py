"""构建三支"减法测试"固件：逐个屏蔽一类帧，看光圈是否失去响应。

逻辑保证：
  * 每支只改 1 个半字（2 字节），等长，不移动任何代码
  * 全部是"屏蔽"（把 cmp 的立即数改成 0xFF，永远不匹配），
    最坏结果是某个操作不响应；绝不会向执行器写未初始化值
  * 预测互斥：要么光圈完全失去响应（该类型=光圈主控），
              要么毫无变化（该类型与光圈无关）

测试A  屏蔽类型5  0x08038F3E  0x2805 -> 0x20FF
测试B  屏蔽类型3  0x08038EC6  0x2803 -> 0x20FF
测试C  屏蔽类型0  0x08038E30  0x2800 -> 0x20FF
"""
import struct, zlib, os, shutil
from Crypto.Cipher import AES

KEY = bytes.fromhex('E3B0C44298FC1C149AFBF4C8996FB924')
SRC = r'PROJECT_ROOT/FirmwareData_user_AF051SF_LENS_B0202_M0301.dat'
SRC = r'PROJECT_ROOT/FirmwareData_user_AF051SF_LENS_B0202_M0301.dat'
if not os.path.exists(SRC):
    SRC = r'PROJECT_ROOT/FirmwareData_user_AF051SF_LENS_B0202_M0301.dat'
OUTDIR = r'PROJECT_ROOT/修正版_v40_CRC修复'
BIN_START = 0x1F600
BIN_SIZE = 391168

TESTS = [
    ('A', 35, 0x08038F3E, 0x2805, 0x20FF, '屏蔽帧类型5（其唯一输出 0x0802E01A(5,5,!)）'),
    ('B', 36, 0x08038EC6, 0x2803, 0x20FF, '屏蔽帧类型3（其唯一输出 0x0802E01A(5,9,[r4+8])）'),
    ('C', 37, 0x08038E30, 0x2800, 0x20FF, '屏蔽帧类型0（其唯一输出 0x0802E01A(5,3,1)）'),
]

d = open(SRC, 'rb').read()
off = 8
chunks, order = {}, []
while off + 8 <= len(d):
    ln = struct.unpack_from('>I', d, off)[0]
    cc = d[off+4:off+8].decode('latin1')
    chunks[cc] = d[off+8:off+8+ln]
    order.append((cc, ln))
    off += 8 + ln
    if cc == 'DEND': break

fdat_enc = chunks['FDAT']
blocks, plain0 = [], bytearray()
for i in range(0, len(fdat_enc), 1024):
    dec = AES.new(KEY, AES.MODE_ECB).decrypt(fdat_enc[i:i+1024])
    size_sf = struct.unpack_from('<H', dec, 2)[0]
    size = size_sf & 0x7FFF
    is_last = (size_sf & 0x8000) != 0
    blocks.append((dec[4:4+size], is_last))
    plain0 += dec[4:4+size]

REF = open(r'C:\f051re\F051_24mm_固件明文镜像_STM32.bin', 'rb').read()

for tag, vmj, addr, old_hw, new_hw, desc in TESTS:
    plain = bytearray(plain0)
    # 版本号
    struct.pack_into('<I', plain, 0x20, (vmj << 8) | 1)
    plain[0x6D960:0x6D964] = ('%02d01' % vmj).encode()
    plain[0x6D206] = vmj
    plain[0x6D20B] = vmj
    # 补丁
    poff = BIN_START + (addr - 0x08000000)
    cur = struct.unpack_from('<H', plain, poff)[0]
    assert cur == old_hw, '%s: 0x%08X 期望 0x%04X 实得 0x%04X' % (tag, addr, old_hw, cur)
    struct.pack_into('<H', plain, poff, new_hw)
    cur_bin = bytes(plain[BIN_START:BIN_START+BIN_SIZE])
    diffs = [i for i in range(BIN_SIZE) if REF[i] != cur_bin[i]]
    # CRC
    crc = zlib.crc32(cur_bin) & 0xFFFFFFFF
    sa = 0x7F200
    se = plain.index(b'ACCYFIRM.BIN,', sa) + len(b'ACCYFIRM.BIN,')
    fields = bytearray(plain[sa:se]).decode().split(',')
    old_crc = fields[1]
    fields[1] = '%08x' % crc
    plain[sa:sa+len(','.join(fields))] = ','.join(fields).encode()
    hdr = zlib.crc32(bytes(plain[0x0C:0x200])) & 0xFFFFFFFF
    struct.pack_into('<I', plain, 0x08, hdr)
    # 重新打包
    nb, pos = [], 0
    for od, il in blocks:
        sz = len(od)
        nb.append((bytes(plain[pos:pos+sz]), il))
        pos += sz
    nf = bytearray()
    for data, il in nb:
        s = len(data) | (0x8000 if il else 0)
        blk = struct.pack('<H', s) + data
        blk = blk.ljust(1020, b'\xff')
        chk = sum(struct.unpack_from('<H', blk, i)[0] for i in range(0, len(blk), 2)) & 0xFFFF
        blk = struct.pack('<H', chk) + blk
        nf += AES.new(KEY, AES.MODE_ECB).encrypt(blk)
    out = bytearray(b'\x89UFU\r\n\x1a\n')
    for cc, ln in order:
        if cc == 'DEND': continue
        data = chunks[cc]
        if cc == 'FDAT': data = bytes(nf)
        out += struct.pack('>I', len(data)) + cc.encode() + data
    out += struct.pack('>I', 4) + b'DEND' + struct.pack('>I', zlib.crc32(bytes(out)) & 0xFFFFFFFF)

    name = 'F051_v%d_test%s.dat' % (vmj, tag)
    p = os.path.join(OUTDIR, name)
    open(p, 'wb').write(bytes(out))
    td = os.path.join(OUTDIR, 'v%d_test%s' % (vmj, tag))
    if os.path.isdir(td): shutil.rmtree(td, ignore_errors=True)
    shutil.copytree(os.path.join(OUTDIR, 'v44_BIN内部版本号修复'), td)
    shutil.copy2(p, os.path.join(td, 'FirmwareData_user_AF051SF_LENS_B0202_M0301.dat'))
    print('=== 测试%s  版本 %d (0x%02X, 机身显示 "%02d") ===' % (tag, vmj, vmj, vmj))
    print('  %s' % desc)
    print('  0x%08X  0x%04X -> 0x%04X   (2 字节)' % (addr, old_hw, new_hw))
    print('  全量差异 %d 字节: %s' % (len(diffs), ' '.join('%05X' % x for x in diffs[:20])))
    print('  CRC %s -> %s' % (old_crc, fields[1]))
    print('  固件: %s' % p)
    print('  刷机: %s\\FirmwareUpdaterEgLens.exe\n' % td)
