"""Build v30: NOP the two blt branches in closed-loop to force direct-to-target.
This makes the aperture send ONE command for full travel (like self-test)
instead of many small steps (33ms overhead per step).
"""
import struct, zlib, os, shutil
from Crypto.Cipher import AES

KEY = bytes.fromhex('E3B0C44298FC1C149AFBF4C8996FB924')
SRC = r'PROJECT_ROOT/FirmwareData_user_AF051SF_LENS_B0202_M0301.dat'
OUTDIR = r'PROJECT_ROOT/修正版_v40_CRC修复'
VMJ = 30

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

# v30 patch: NOP two blt branches in closed-loop
# Closed-loop at 0x080378D6.
# Direction 1 (closing): 0x08037956: blt 0x803795e (02 DB) -> NOP (00 BF)
# Direction 2 (opening): 0x08037972: blt 0x803797a (02 DB) -> NOP (00 BF)
# File offset in BIN = addr - 0x08000000; in plaintext = 0x1F600 + BIN_offset

p1 = 0x1F600 + 0x37956
p2 = 0x1F600 + 0x37972

old1 = bytes(plain[p1:p1+2])
old2 = bytes(plain[p2:p2+2])
print(f"Patch 1 at 0x{p1:X}: {old1.hex()} (expect 02db)")
print(f"Patch 2 at 0x{p2:X}: {old2.hex()} (expect 02db)")

assert old1.hex() == '02db', f"Patch1 mismatch: {old1.hex()}"
assert old2.hex() == '02db', f"Patch2 mismatch: {old2.hex()}"

plain[p1:p1+2] = bytes.fromhex('00bf')  # NOP
plain[p2:p2+2] = bytes.fromhex('00bf')  # NOP

print("Patched both blt -> NOP")
print("Now closed-loop always jumps to final target in one step")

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

outpath = os.path.join(OUTDIR, 'F051_v30_force_direct.dat')
open(outpath, 'wb').write(bytes(out))
print(f"\nBuilt: F051_v30_force_direct.dat ({len(out)} bytes)")

# Create test folder
testDir = os.path.join(OUTDIR, 'v30_force_direct')
if os.path.exists(testDir): shutil.rmtree(testDir)
shutil.copytree(os.path.join(OUTDIR, 'v44_BIN内部版本号修复'), testDir)
shutil.copy2(outpath, os.path.join(testDir, 'FirmwareData_user_AF051SF_LENS_B0202_M0301.dat'))
print(f"Test folder: {testDir}")
print(f"Run: {testDir}\\FirmwareUpdaterEgLens.exe")
