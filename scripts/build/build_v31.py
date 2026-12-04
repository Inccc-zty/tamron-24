"""Build v31: Force A=0 (no idle passes between aperture stops).
This is the patch v27 DESCRIBED but never actually applied.
At 0x08038416: ldrb r0, [r1, 0xc] (08 7b) -> movs r0, #0 (00 20)
This forces [0x20007FD8+0x0C] read to always return 0,
so A (idle passes between stops) is always 0, like self-test.
"""
import struct, zlib, os, shutil
from Crypto.Cipher import AES

KEY = bytes.fromhex('E3B0C44298FC1C149AFBF4C8996FB924')
SRC = r'PROJECT_ROOT/FirmwareData_user_AF051SF_LENS_B0202_M0301.dat'
OUTDIR = r'PROJECT_ROOT/修正版_v40_CRC修复'
VMJ = 31
BIN_START = 0x1F600
BIN_SIZE = 391168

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

# Version
struct.pack_into('<I', plain, 0x20, (VMJ << 8) | 1)
plain[0x6D960:0x6D964] = f'{VMJ:02d}01'.encode()
plain[0x6D206] = VMJ
plain[0x6D20B] = VMJ

# THE patch: 0x08038416: ldrb r0, [r1, 0xc] -> movs r0, #0
# BIN offset = 0x38416, plaintext offset = 0x1F600 + 0x38416
poff = BIN_START + 0x38416
old = bytes(plain[poff:poff+2])
print(f"At 0x{poff:X} (0x08038416): {old.hex()}")
print(f"Expected: 087b (ldrb r0, [r3, 0xc]) or similar")

# Let's check what's actually there
# v27 script says: 0x08038416 ldrb r0, [r1, 0xc] = 08 7b
# But let's verify
print(f"Bytes: {old.hex(' ')}")

# 08 7b = ldrb r3, [r1, 0xc] in Thumb? Let's check
# LDRB Rd, [Rn, #imm5*1]: 011 1 imm5 Rn Rd
# 08 7b = 0111 1011 0000 1000
#   op=01111, imm5=01100=12, Rn=001=r1, Rd=000=r0
# Yes: ldrb r0, [r1, #12] = ldrb r0, [r1, #0xc]
assert old.hex() == '087b', f"Expected 087b, got {old.hex()}"

# Patch: movs r0, #0 = 00 20
plain[poff:poff+2] = bytes.fromhex('0020')
print(f"Patched: 087b (ldrb r0,[r1,#0xc]) -> 0020 (movs r0, #0)")
print("This forces A=0 always (no idle passes between aperture stops)")

# CRC
bin_data = bytes(plain[BIN_START:BIN_START+BIN_SIZE])
new_bin_crc = zlib.crc32(bin_data) & 0xFFFFFFFF
sum_abs = 0x7F200
sum_end = plain.index(b'ACCYFIRM.BIN,', sum_abs) + len(b'ACCYFIRM.BIN,')
fields = bytearray(plain[sum_abs:sum_end]).decode().split(',')
fields[1] = f'{new_bin_crc:08x}'
plain[sum_abs:sum_abs+len(','.join(fields))] = ','.join(fields).encode()

hdr_crc = zlib.crc32(bytes(plain[0x0C:0x200])) & 0xFFFFFFFF
struct.pack_into('<I', plain, 0x08, hdr_crc)

# Rebuild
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

outpath = os.path.join(OUTDIR, 'F051_v31_no_idle.dat')
open(outpath, 'wb').write(bytes(out))
print(f"\nBuilt: F051_v31_no_idle.dat ({len(out)} bytes)")

testDir = os.path.join(OUTDIR, 'v31_no_idle')
if os.path.exists(testDir): shutil.rmtree(testDir)
shutil.copytree(os.path.join(OUTDIR, 'v44_BIN内部版本号修复'), testDir)
shutil.copy2(outpath, os.path.join(testDir, 'FirmwareData_user_AF051SF_LENS_B0202_M0301.dat'))
print(f"Run: {testDir}\\FirmwareUpdaterEgLens.exe")
