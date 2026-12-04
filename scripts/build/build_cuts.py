"""构建三支"信号切断"测试固件（比原方案安全得多）。

设计依据（全部已核对）：
  * 0x08038E28 按帧类型顺序分派，每个类型块的唯一设备输出是 bl 0x0802E01A(...)
  * 五处 bl 的【返回值全部未被使用】（每个调用点后第一条就是 movs r0,0）
    ⇒ 换成 nop.w 绝不会留下未初始化寄存器
  * 帧消费 bl 0x08037864 保持不变 ⇒ 帧流水线不会停摆
  * 帧类型只有 0/1/3/4/5/8 会被写出；类型 4 的块没有设备输出

  v35  切类型5 的两个输出   0x08038F72 + 0x08038FE6
  v36  切类型3 的输出       0x08038EE6
  v37  切类型0+1 的输出     0x08038E50 + 0x08038EA4
"""
import struct, zlib, os, shutil
from Crypto.Cipher import AES

KEY = bytes.fromhex('E3B0C44298FC1C149AFBF4C8996FB924')
SRC = r'PROJECT_ROOT/FirmwareData_user_AF051SF_LENS_B0202_M0301.dat'
OUTDIR = r'PROJECT_ROOT/修正版_v40_CRC修复'
BIN_START = 0x1F600
BIN_SIZE = 391168
NOPW = 0xF3AF8000

TESTS = [
    ('A5', 35, [0x08038F72, 0x08038FE6], '切类型5 的两个设备输出 (ch=5)'),
    ('B3', 36, [0x08038EE6],             '切类型3 的设备输出 (ch=9)'),
    ('C01', 37, [0x08038E50, 0x08038EA4], '切类型0(ch=3) + 类型1(ch=4) 的设备输出'),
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
fdat = chunks['FDAT']
blocks, plain0 = [], bytearray()
for i in range(0, len(fdat), 1024):
    dec = AES.new(KEY, AES.MODE_ECB).decrypt(fdat[i:i+1024])
    sf = struct.unpack_from('<H', dec, 2)[0]
    sz = sf & 0x7FFF
    blocks.append((dec[4:4+sz], (sf & 0x8000) != 0))
    plain0 += dec[4:4+sz]
REF = open(r'C:\f051re\F051_24mm_固件明文镜像_STM32.bin', 'rb').read()

for tag, vmj, addrs, desc in TESTS:
    plain = bytearray(plain0)
    struct.pack_into('<I', plain, 0x20, (vmj << 8) | 1)
    plain[0x6D960:0x6D964] = ('%02d01' % vmj).encode()
    plain[0x6D206] = vmj
    plain[0x6D20B] = vmj
    for a in addrs:
        p = BIN_START + (a - 0x08000000)
        cur = struct.unpack_from('<I', plain, p)[0]
        # 校验它确实是 bl 0x0802E01A（半字 F5 F7 / 高半字随偏移变）
        hw0 = struct.unpack_from('<H', plain, p)[0]
        assert hw0 == 0xF7F5, '0x%08X 半字0应为0xF7F5，实得0x%04X' % (a, hw0)
        struct.pack_into('<I', plain, p, NOPW)
        print('  0x%08X  0x%08X -> 0x%08X (nop.w)' % (a, cur, NOPW))
    cur_bin = bytes(plain[BIN_START:BIN_START+BIN_SIZE])
    diffs = [i for i in range(BIN_SIZE) if REF[i] != cur_bin[i]]
    crc = zlib.crc32(cur_bin) & 0xFFFFFFFF
    sa = 0x7F200
    se = plain.index(b'ACCYFIRM.BIN,', sa) + len(b'ACCYFIRM.BIN,')
    f = bytearray(plain[sa:se]).decode().split(',')
    oc = f[1]; f[1] = '%08x' % crc
    plain[sa:sa+len(','.join(f))] = ','.join(f).encode()
    struct.pack_into('<I', plain, 0x08, zlib.crc32(bytes(plain[0x0C:0x200])) & 0xFFFFFFFF)
    nb, pos = [], 0
    for od, il in blocks:
        nb.append((bytes(plain[pos:pos+len(od)]), il)); pos += len(od)
    nf = bytearray()
    for data, il in nb:
        s = len(data) | (0x8000 if il else 0)
        blk = struct.pack('<H', s) + data
        blk = blk.ljust(1020, b'\xff')
        chk = sum(struct.unpack_from('<H', blk, i)[0] for i in range(0, len(blk), 2)) & 0xFFFF
        nf += AES.new(KEY, AES.MODE_ECB).encrypt(struct.pack('<H', chk) + blk)
    out = bytearray(b'\x89UFU\r\n\x1a\n')
    for cc, ln in order:
        if cc == 'DEND': continue
        data = chunks[cc]
        if cc == 'FDAT': data = bytes(nf)
        out += struct.pack('>I', len(data)) + cc.encode() + data
    out += struct.pack('>I', 4) + b'DEND' + struct.pack('>I', zlib.crc32(bytes(out)) & 0xFFFFFFFF)
    nm = 'F051_v%d_cut%s.dat' % (vmj, tag)
    pp = os.path.join(OUTDIR, nm)
    open(pp, 'wb').write(bytes(out))
    td = os.path.join(OUTDIR, 'v%d_cut%s' % (vmj, tag))
    if os.path.isdir(td): shutil.rmtree(td, ignore_errors=True)
    shutil.copytree(os.path.join(OUTDIR, 'v44_BIN内部版本号修复'), td)
    shutil.copy2(pp, os.path.join(td, 'FirmwareData_user_AF051SF_LENS_B0202_M0301.dat'))
    print('=== %s  版本 %d (机身显示 "%02d")  %s' % (tag, vmj, vmj, desc))
    print('    全量差异 %d 字节  CRC %s -> %s' % (len(diffs), oc, f[1]))
    print('    刷机: %s\\FirmwareUpdaterEgLens.exe\n' % td)
