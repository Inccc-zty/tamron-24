"""Clean round-trip test: decrypt FDAT, re-encrypt, rebuild UFU, compare to original"""
import struct, zlib
from Crypto.Cipher import AES

KEY = bytes.fromhex('E3B0C44298FC1C149AFBF4C8996FB924')
SRC = r'PROJECT_ROOT/FirmwareData_user_AF051SF_LENS_B0202_M0301.dat'

d = open(SRC, 'rb').read()

# Parse UFU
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

# Decrypt FDAT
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

# Re-encrypt (no modifications)
new_fdat = bytearray()
for data, is_last in blocks:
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
    if cc == 'FDAT':
        data = bytes(new_fdat)
    out += struct.pack('>I', len(data)) + cc.encode() + data

dend_crc = zlib.crc32(bytes(out)) & 0xFFFFFFFF
out += struct.pack('>I', 4) + b'DEND' + struct.pack('>I', dend_crc)

# Compare
if bytes(out) == d:
    print("[OK] Clean round-trip: whole DAT matches original exactly!")
else:
    diffs = sum(1 for i in range(min(len(out), len(d))) if out[i] != d[i])
    print(f"[FAIL] {diffs} bytes differ out of {len(d)}")
    first = next(i for i in range(len(d)) if out[i] != d[i])
    print(f"First diff at offset {first}")
    print(f"  Original: {d[first:first+16].hex(' ')}")
    print(f"  Rebuilt:  {bytes(out[first:first+16]).hex(' ')}")
    
    # Check DEND
    orig_dend = d[-4:]
    new_dend = bytes(out[-4:])
    print(f"\nOriginal DEND CRC: {orig_dend.hex()}")
    print(f"Rebuilt DEND CRC: {new_dend.hex()}")
