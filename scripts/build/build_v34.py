# -*- coding: utf-8 -*-
"""Build v34 (revised): single replacement -- 2 aperture steps per pass instead of 1.

WHY ONLY ONE:
  0x08035C10 does  [0x20007A14+0x18] += [0x20007DB8+0x20]   every pass.
  [0x20007DB8+0x20] has ZERO writers firmware-wide, so it is a read-only constant,
  but its initial value lives in the .data init image, and the .data copy loop is in
  the un-disassembled gap 0x08000000-0x08002FFF. Its value is NOT verified.
  If it is non-zero, removing BOTH no-op calls would cancel that correction every
  pass -> systematic undershoot. Keeping one of them leaves a correction in place.

  0x08035C1E reads the SAME field, so it has the same uncertainty -- leave it alone.

So: replace only 0x08034F9E (bl 0x08035C10) -> bl 0x0803705C.
    0x08034F9E / 0x08034FA2 / 0x08034FA6 are all 0x0803705C, so the pass now
    steps twice. 18 stops -> 9 passes -> 0.6 s -> ~0.3 s.

  0x08034F9E  0xFE37F000 (bl 0x08035C10) -> 0xF85DF002 (bl 0x0803705C)

Version 34 (0x22) -> body displays "22".
"""
import struct, zlib, os, shutil
from Crypto.Cipher import AES

KEY = bytes.fromhex('E3B0C44298FC1C149AFBF4C8996FB924')
SRC = r'PROJECT_ROOT/FirmwareData_user_AF051SF_LENS_B0202_M0301.dat'
OUTDIR = r'PROJECT_ROOT/修正版_v40_CRC修复'
VMJ = 34
BIN_START = 0x1F600
BIN_SIZE = 391168

def bl_encode(src, dst):
    off = dst - (src + 4)
    S = (off >> 24) & 1; I1 = (off >> 23) & 1; I2 = (off >> 22) & 1
    imm10 = (off >> 12) & 0x3FF; imm11 = (off >> 1) & 0x7FF
    J1 = (~I1 ^ S) & 1; J2 = (~I2 ^ S) & 1
    return ((0xD000 | (J1 << 13) | (J2 << 11) | imm11) << 16) | (0xF000 | (S << 10) | imm10)

SELFTEST = [(0x08034F9A, 0x080376C6), (0x08034F9E, 0x08035C10), (0x08034FA2, 0x08035C1E),
            (0x08034FA6, 0x0803705C), (0x08034FAA, 0x08033562), (0x08034FAE, 0x0803361E),
            (0x08034FB2, 0x080370AE), (0x08034FB6, 0x08037042), (0x08034FBA, 0x08035190),
            (0x08034FC2, 0x080392F8)]
REF = open(r'C:\f051re\F051_24mm_固件明文镜像_STM32.bin', 'rb').read()
print('=== 编码器自检 ===')
allok = True
for a, t in SELFTEST:
    want = struct.unpack_from('<I', REF, a - 0x08000000)[0]
    got = bl_encode(a, t)
    same = (got == want); allok &= same
    print('  0x%08X -> 0x%08X  %08X  %s' % (a, t, got, 'OK' if same else 'MISMATCH'))
assert allok, 'BL encoder self-test FAILED'
print('编码器 10/10 通过\n')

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
blocks, plain = [], bytearray()
for i in range(0, len(fdat_enc), 1024):
    dec = AES.new(KEY, AES.MODE_ECB).decrypt(fdat_enc[i:i+1024])
    size_sf = struct.unpack_from('<H', dec, 2)[0]
    size = size_sf & 0x7FFF
    is_last = (size_sf & 0x8000) != 0
    blocks.append((dec[4:4+size], is_last))
    plain += dec[4:4+size]

struct.pack_into('<I', plain, 0x20, (VMJ << 8) | 1)
plain[0x6D960:0x6D964] = f'{VMJ:02d}01'.encode()
plain[0x6D206] = VMJ
plain[0x6D20B] = VMJ

# 只改一处
A, OLD_T, NEW_T = 0x08034F9E, 0x08035C10, 0x0803705C
poff = BIN_START + (A - 0x08000000)
cur = struct.unpack_from('<I', plain, poff)[0]
assert cur == bl_encode(A, OLD_T), 'expect %08X got %08X' % (bl_encode(A, OLD_T), cur)
new = bl_encode(A, NEW_T)
struct.pack_into('<I', plain, poff, new)
print('0x%08X  0x%08X (bl 0x%08X)  ->  0x%08X (bl 0x%08X)   bytes %s'
      % (A, cur, OLD_T, new, NEW_T, ' '.join('%02X' % b for b in struct.pack('<I', new))))
print('保留: 0x08034FA2 bl 0x08035C1E (未动，作为兜底修正)')

cur_bin = bytes(plain[BIN_START:BIN_START+BIN_SIZE])
diffs = [i for i in range(BIN_SIZE) if REF[i] != cur_bin[i]]
print('\nTotal differing bytes vs stock BIN: %d' % len(diffs))
print('  ' + ' '.join('%05X' % i for i in diffs[:40]))

new_bin_crc = zlib.crc32(cur_bin) & 0xFFFFFFFF
sum_abs = 0x7F200
sum_end = plain.index(b'ACCYFIRM.BIN,', sum_abs) + len(b'ACCYFIRM.BIN,')
fields = bytearray(plain[sum_abs:sum_end]).decode().split(',')
old_crc = fields[1]
fields[1] = '%08x' % new_bin_crc
plain[sum_abs:sum_abs+len(','.join(fields))] = ','.join(fields).encode()
print('\nBIN CRC: %s -> %s' % (old_crc, fields[1]))

hdr_crc = zlib.crc32(bytes(plain[0x0C:0x200])) & 0xFFFFFFFF
struct.pack_into('<I', plain, 0x08, hdr_crc)

new_blocks, pos = [], 0
for orig_data, is_last in blocks:
    sz = len(orig_data)
    new_blocks.append((bytes(plain[pos:pos+sz]), is_last))
    pos += sz
new_fdat = bytearray()
for data, is_last in new_blocks:
    size_sf = len(data)
    if is_last: size_sf |= 0x8000
    blk = struct.pack('<H', size_sf) + data
    blk = blk.ljust(1020, b'\xff')
    checksum = sum(struct.unpack_from('<H', blk, i)[0] for i in range(0, len(blk), 2)) & 0xFFFF
    blk = struct.pack('<H', checksum) + blk
    new_fdat += AES.new(KEY, AES.MODE_ECB).encrypt(blk)

out = bytearray(b'\x89UFU\r\n\x1a\n')
for cc, ln in order:
    if cc == 'DEND': continue
    data = chunks[cc]
    if cc == 'FDAT': data = bytes(new_fdat)
    out += struct.pack('>I', len(data)) + cc.encode() + data
dend_crc = zlib.crc32(bytes(out)) & 0xFFFFFFFF
out += struct.pack('>I', 4) + b'DEND' + struct.pack('>I', dend_crc)

outpath = os.path.join(OUTDIR, 'F051_v34_double_step.dat')
open(outpath, 'wb').write(bytes(out))
print('\nBuilt: %s (%d bytes)' % (outpath, len(out)))

testDir = os.path.join(OUTDIR, 'v34_double_step')
if os.path.isdir(testDir): shutil.rmtree(testDir, ignore_errors=True)
shutil.copytree(os.path.join(OUTDIR, 'v44_BIN内部版本号修复'), testDir)
shutil.copy2(outpath, os.path.join(testDir, 'FirmwareData_user_AF051SF_LENS_B0202_M0301.dat'))
print('Run: %s\\FirmwareUpdaterEgLens.exe' % testDir)
