"""Build v19: Change buffer[0xA] from 0x100 to 0x0002 (minimum fast value).
At BIN+0x3A878: mov.w r2, #0x100 -> mov.w r2, #0x2
Version 19."""
import struct, zlib, os, shutil
from Crypto.Cipher import AES

KEY = bytes.fromhex('E3B0C44298FC1C149AFBF4C8996FB924')
SRC = r'PROJECT_ROOT/FirmwareData_user_AF051SF_LENS_B0202_M0301.dat'
OUTDIR = r'PROJECT_ROOT/修正版_v40_CRC修复'
VMJ = 19

d = open(SRC, 'rb').read()
off = 8
chunks = {}
order = []
while off + 8 <= len(d):
    ln = struct.unpack_from('>I', d, off)[0]
    cc = d[off+4:off+8].decode('latin1')
    chunks[cc] = d[off+8:off+8+ln]
    order.append((cc, ln))
    off += 8 + ln
    if cc == 'DEND': break

fdat_enc = chunks['FDAT']
blocks = []
plain = bytearray()
for i in range(0, len(fdat_enc), 1024):
    block = fdat_enc[i:i+1024]
    dec = AES.new(KEY, AES.MODE_ECB).decrypt(block)
    size_sf = struct.unpack_from('<H', dec, 2)[0]
    size = size_sf & 0x7FFF
    is_last = (size_sf & 0x8000) != 0
    blocks.append((dec[4:4+size], is_last))
    plain += dec[4:4+size]

# Version changes
struct.pack_into('<I', plain, 0x20, (VMJ << 8) | 1)
ver_str = f'{VMJ:02d}01'.encode()
plain[0x6D960:0x6D964] = ver_str
plain[0x6D206] = VMJ
plain[0x6D20B] = VMJ

# v19 patch: buffer[0xA] = 2 instead of 0x100
# At plaintext 0x1F600+0x3A878: 4F F4 80 72 (mov.w r2, #0x100)
# Change to mov.w r2, #2
# Thumb-2 MOVW r2, #2: encoding = f2 05 02 32
# Let's verify: MOVW Rd, #imm16
# 11110 i 10 0100 imm4 | 0 imm3 Rd imm8
# For r2, imm=2:
# hw1: 11110 i 10 0100 imm4 = 0xF240 | (i<<10) | imm4
# imm=2: imm4=0, i=0 -> 0xF240
# hw2: 0 imm3 Rd imm8 = 0x0002 | (2<<8) = 0x0202
# So bytes: 40 F2 02 02 in LE = 40 F2 02 02? No...
# Let me use keystone to be sure

byte_off = 0x1F600 + 0x3A878
old = bytes(plain[byte_off:byte_off+4])
print(f"Old bytes at 0x3A878: {old.hex()}")
assert old.hex() == '4ff48072', f"Expected 4ff48072, got {old.hex()}"

# mov.w r2, #2 in Thumb-2
# Using keystone:
from keystone import *
ks = KS_ARCH_ARM, KS_MODE_THUMB
ks = Ks(KS_ARCH_ARM, KS_MODE_THUMB)
encoding, count = ks.asm("mov.w r2, #2", 0x3A878)
new_bytes = bytes(encoding)
print(f"New instruction bytes: {new_bytes.hex()}")
assert len(new_bytes) == 4
plain[byte_off:byte_off+4] = new_bytes
print(f"buffer[0xA] = 2 (was 0x100=256) - minimum fast speed value")

# BIN CRC32
bin_data = bytes(plain[0x1F600:0x1F600+391168])
new_bin_crc = zlib.crc32(bin_data) & 0xFFFFFFFF
sum_abs = 0x7F200
sum_end = plain.index(b'ACCYFIRM.BIN,', sum_abs) + len(b'ACCYFIRM.BIN,')
fields = bytearray(plain[sum_abs:sum_end]).decode().split(',')
fields[1] = f'{new_bin_crc:08x}'
new_sum = ','.join(fields).encode()
plain[sum_abs:sum_abs+len(new_sum)] = new_sum

# Header CRC32
hdr_crc = zlib.crc32(bytes(plain[0x0C:0x200])) & 0xFFFFFFFF
struct.pack_into('<I', plain, 0x08, hdr_crc)

# Rebuild blocks
new_blocks = []
pos = 0
for orig_data, is_last in blocks:
    sz = len(orig_data)
    new_blocks.append((bytes(plain[pos:pos+sz]), is_last))
    pos += sz

# Re-encrypt
new_fdat = bytearray()
for data, is_last in new_blocks:
    size_sf = len(data)
    if is_last: size_sf |= 0x8000
    block = struct.pack('<H', size_sf) + data
    block = block.ljust(1020, b'\xff')
    checksum = sum(struct.unpack_from('<H', block, i)[0] for i in range(0, len(block), 2)) & 0xFFFF
    block = struct.pack('<H', checksum) + block
    new_fdat += AES.new(KEY, AES.MODE_ECB).encrypt(block)

# Rebuild UFU
out = bytearray()
out += b'\x89UFU\r\n\x1a\n'
for cc, ln in order:
    if cc == 'DEND': continue
    data = chunks[cc]
    if cc == 'FDAT': data = bytes(new_fdat)
    out += struct.pack('>I', len(data)) + cc.encode() + data
dend_crc = zlib.crc32(bytes(out)) & 0xFFFFFFFF
out += struct.pack('>I', 4) + b'DEND' + struct.pack('>I', dend_crc)

outpath = os.path.join(OUTDIR, 'F051_v19_speed2.dat')
open(outpath, 'wb').write(bytes(out))
print(f"\nBuilt: F051_v19_speed2.dat ({len(out)} bytes)")

testDir = os.path.join(OUTDIR, 'v19_speed2')
if os.path.exists(testDir): shutil.rmtree(testDir)
shutil.copytree(os.path.join(OUTDIR, 'v44_BIN内部版本号修复'), testDir)
shutil.copy2(outpath, os.path.join(testDir, 'FirmwareData_user_AF051SF_LENS_B0202_M0301.dat'))
print(f"Test folder: {testDir}")
