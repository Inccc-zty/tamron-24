"""Build v7: version 7 + revert TIM1 ARR + change TIM3 ARR 0xFFFF->0x100"""
import struct, zlib, os
from Crypto.Cipher import AES

KEY = bytes.fromhex('E3B0C44298FC1C149AFBF4C8996FB924')
SRC = r'PROJECT_ROOT/FirmwareData_user_AF051SF_LENS_B0202_M0301.dat'
OUTDIR = r'PROJECT_ROOT/修正版_v40_CRC修复'

VMJ = 7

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

# 1. Version: UDTRFIRM header
struct.pack_into('<I', plain, 0x20, (VMJ << 8) | 1)

# 2. Version: ASCII string
ver_str = f'{VMJ:02d}01'.encode()
plain[0x6D960:0x6D964] = ver_str

# 3. Version: BIN internal binary
plain[0x6D206] = VMJ
plain[0x6D20B] = VMJ

# 4. Iris software delay: keep 0x14->0x01 (harmless)
for bin_off in [0x3A44A, 0x3A4A6]:
    plain[0x1F600 + bin_off] = 0x01

# 5. TIM1 ARR: REVERT to original (mov.w r0, #0x100 = 4f f4 80 70)
#    v6 changed it to 20 22 00 bf, but TIM1 is focus timer, not iris
tim1_arr_off = 0x1F600 + 0x3329E
plain[tim1_arr_off:tim1_arr_off+4] = bytes([0x4f, 0xf4, 0x80, 0x70])
print(f"TIM1 ARR reverted to original: {plain[tim1_arr_off:tim1_arr_off+4].hex(' ')}")

# 6. TIM3 ARR: change from 0xFFFF to 0x100 (256)
#    Original at BIN+0x331AA: 4f f6 ff 70 = movw r0, #0xffff
#    New: 4f f2 00 10 = movw r0, #0x100
tim3_arr_off = 0x1F600 + 0x331AA
print(f"TIM3 ARR original: {plain[tim3_arr_off:tim3_arr_off+4].hex(' ')}")
plain[tim3_arr_off:tim3_arr_off+4] = bytes([0x4f, 0xf2, 0x00, 0x10])
print(f"TIM3 ARR new:     {plain[tim3_arr_off:tim3_arr_off+4].hex(' ')} (movw r0, #0x100)")

# 7. BIN CRC32
bin_data = bytes(plain[0x1F600:0x1F600+391168])
new_bin_crc = zlib.crc32(bin_data) & 0xFFFFFFFF
sum_abs = 0x7F200
sum_end = plain.index(b'ACCYFIRM.BIN,', sum_abs) + len(b'ACCYFIRM.BIN,')
fields = bytearray(plain[sum_abs:sum_end]).decode().split(',')
fields[1] = f'{new_bin_crc:08x}'
new_sum = ','.join(fields).encode()
plain[sum_abs:sum_abs+len(new_sum)] = new_sum

# 8. Header CRC32
hdr_crc = zlib.crc32(bytes(plain[0x0C:0x200])) & 0xFFFFFFFF
struct.pack_into('<I', plain, 0x08, hdr_crc)

# 9. Rebuild blocks
new_blocks = []
pos = 0
for orig_data, is_last in blocks:
    sz = len(orig_data)
    new_blocks.append((bytes(plain[pos:pos+sz]), is_last))
    pos += sz

# 10. Re-encrypt
new_fdat = bytearray()
for data, is_last in new_blocks:
    size_sf = len(data)
    if is_last: size_sf |= 0x8000
    block = struct.pack('<H', size_sf) + data
    block = block.ljust(1020, b'\xff')
    checksum = sum(struct.unpack_from('<H', block, i)[0] for i in range(0, len(block), 2)) & 0xFFFF
    block = struct.pack('<H', checksum) + block
    new_fdat += AES.new(KEY, AES.MODE_ECB).encrypt(block)

# 11. Rebuild UFU
out = bytearray()
out += b'\x89UFU\r\n\x1a\n'
for cc, ln in order:
    if cc == 'DEND': continue
    data = chunks[cc]
    if cc == 'FDAT': data = bytes(new_fdat)
    out += struct.pack('>I', len(data)) + cc.encode() + data
dend_crc = zlib.crc32(bytes(out)) & 0xFFFFFFFF
out += struct.pack('>I', 4) + b'DEND' + struct.pack('>I', dend_crc)

outpath = os.path.join(OUTDIR, 'F051_v7_tim3.dat')
open(outpath, 'wb').write(bytes(out))
print(f"\nBuilt: F051_v7_tim3.dat ({len(out)} bytes)")
print(f"  Version: 7.01")
print(f"  TIM1 ARR: reverted to original 256")
print(f"  TIM3 ARR: 0xFFFF -> 0x100 (256)")
print(f"  HdrCRC=0x{hdr_crc:08X}, BinCRC=0x{new_bin_crc:08X}, DEND=0x{dend_crc:08X}")
