"""Build v33 (方案 A): NOP out the "clear frame-pending flag" at the entry of 0x08037A02,
so the response loop 0x080376C6 re-enters and answers the NEWEST frame instead of
draining stale ones one by one (coalescing).

Patch (2 bytes, same length):
  0x08037A1C  0xF88A  strb r0,[sl,4]   ->  0xBF00  nop

Termination is bounded: the real response path 0x08038560 clears [0x20007EC0+4] at
0x0803857E, so the loop ends once a frame is actually answered.

Version 33 (0x21) -> body displays "21".
"""
import struct, zlib, os, shutil
from Crypto.Cipher import AES

KEY = bytes.fromhex('E3B0C44298FC1C149AFBF4C8996FB924')
SRC = r'PROJECT_ROOT/FirmwareData_user_AF051SF_LENS_B0202_M0301.dat'
OUTDIR = r'PROJECT_ROOT/修正版_v40_CRC修复'
VMJ = 33
BIN_START = 0x1F600
BIN_SIZE = 391168

# ---- 改动点 ----
PATCH_ADDR = 0x08037A1C          # 0x08037A1A movs r0,0 ; 0x08037A1C strb r0,[sl,4]
PATCH_OLD = 0xF88A                # strb r0,[sl,4]
PATCH_NEW = 0xBF00                # nop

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

# ---- 版本号 ----
struct.pack_into('<I', plain, 0x20, (VMJ << 8) | 1)
plain[0x6D960:0x6D964] = f'{VMJ:02d}01'.encode()
plain[0x6D206] = VMJ
plain[0x6D20B] = VMJ

# ---- 打补丁 ----
poff = BIN_START + (PATCH_ADDR - 0x08000000)
old = bytes(plain[poff:poff+2])
cur = struct.unpack_from('<H', plain, poff)[0]
print(f"At 0x{poff:X} (0x{PATCH_ADDR:08X}): {old.hex(' ')}  (halfword 0x{cur:04X})")
assert cur == PATCH_OLD, f"Expected {PATCH_OLD:04X}, got {cur:04X}"

struct.pack_into('<H', plain, poff, PATCH_NEW)
print(f"Patched: {PATCH_OLD:04X} -> {PATCH_NEW:04X}  (strb r0,[sl,4] -> nop)")
print("方案A / coalescing: response loop now re-enters and answers the NEWEST frame.")

# ---- 全量 diff 校验 ----
ref = open(r'C:\f051re\F051_24mm_固件明文镜像_STM32.bin', 'rb').read()
cur_bin = bytes(plain[BIN_START:BIN_START+BIN_SIZE])
diffs = [i for i in range(BIN_SIZE) if ref[i] != cur_bin[i]]
print(f"\nTotal differing bytes vs stock BIN: {len(diffs)}")
print("  " + ' '.join(f'{i:05X}' for i in diffs[:40]))

# ---- CRC ----
new_bin_crc = zlib.crc32(cur_bin) & 0xFFFFFFFF
sum_abs = 0x7F200
sum_end = plain.index(b'ACCYFIRM.BIN,', sum_abs) + len(b'ACCYFIRM.BIN,')
fields = bytearray(plain[sum_abs:sum_end]).decode().split(',')
old_crc = fields[1]
fields[1] = f'{new_bin_crc:08x}'
plain[sum_abs:sum_abs+len(','.join(fields))] = ','.join(fields).encode()
print(f"\nBIN CRC: {old_crc} -> {fields[1]}")

hdr_crc = zlib.crc32(bytes(plain[0x0C:0x200])) & 0xFFFFFFFF
struct.pack_into('<I', plain, 0x08, hdr_crc)

# ---- 重新打包 ----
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

outpath = os.path.join(OUTDIR, 'F051_v33_coalesce.dat')
open(outpath, 'wb').write(bytes(out))
print(f"\nBuilt: {outpath} ({len(out)} bytes)")

testDir = os.path.join(OUTDIR, 'v33_coalesce')
if os.path.exists(testDir): shutil.rmtree(testDir)
shutil.copytree(os.path.join(OUTDIR, 'v44_BIN内部版本号修复'), testDir)
shutil.copy2(outpath, os.path.join(testDir, 'FirmwareData_user_AF051SF_LENS_B0202_M0301.dat'))
print(f"Run: {testDir}\\FirmwareUpdaterEgLens.exe")
