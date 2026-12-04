"""Build v16: version 16 + change cmd_buf[0xD] (last untested byte in UART packet)
Based on clean official Ver.03.
At buffer init 0x3A870: change from writing cmd_buf[9]=0 to writing cmd_buf[0xD]=0x10
"""
import struct, zlib, os, shutil
from Crypto.Cipher import AES

KEY = bytes.fromhex('E3B0C44298FC1C149AFBF4C8996FB924')
SRC = r'PROJECT_ROOT/FirmwareData_user_AF051SF_LENS_B0202_M0301.dat'
OUTDIR = r'PROJECT_ROOT/修正版_v40_CRC修复'

VMJ = 16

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

# Version changes (3 locations)
struct.pack_into('<I', plain, 0x20, (VMJ << 8) | 1)
ver_str = f'{VMJ:02d}01'.encode()
plain[0x6D960:0x6D964] = ver_str
plain[0x6D206] = VMJ
plain[0x6D20B] = VMJ

# v16 change: at plaintext offset 0x1F600+0x3A870 (buffer init):
# Old: 00 22 (movs r2,#0) + 4a 72 (strb r2,[r1,#9])  → cmd_buf[9]=0
# New: 10 22 (movs r2,#0x10) + 4d 70 (strb r2,[r1,#0xD]) → cmd_buf[0xD]=0x10
# cmd_buf[9] stays 0 (zero-initialized at power-on)
byte_off = 0x1F600 + 0x3A870
old = bytes(plain[byte_off:byte_off+4])
print(f"Old bytes at 0x3A870: {old.hex()}")
assert old == bytes.fromhex('00224a72'), f"Unexpected: {old.hex()}"
plain[byte_off:byte_off+4] = bytes.fromhex('10224d70')
print(f"New bytes: 10 22 4d 70 (movs r2,#0x10; strb r2,[r1,#0xD])")
print(f"→ cmd_buf[0xD] = 0x10 (14th byte in UART packet, was uninitialized=0)")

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

outpath = os.path.join(OUTDIR, 'F051_v16_cmd_buf_D.dat')
open(outpath, 'wb').write(bytes(out))
print(f"\nBuilt: F051_v16_cmd_buf_D.dat ({len(out)} bytes)")
print(f"Version: 16.01")

# Create test folder
testDir = os.path.join(OUTDIR, 'v16_cmd_buf_D')
if os.path.exists(testDir): shutil.rmtree(testDir)
shutil.copytree(os.path.join(OUTDIR, 'v44_BIN内部版本号修复'), testDir)
shutil.copy2(outpath, os.path.join(testDir, 'FirmwareData_user_AF051SF_LENS_B0202_M0301.dat'))
print(f"Test folder: {testDir}")
