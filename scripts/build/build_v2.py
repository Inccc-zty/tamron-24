"""
F051 固件构建器 v2 — 修正了 0xFF padding 和块校验和
"""
import struct, zlib, os
from Crypto.Cipher import AES

KEY = bytes.fromhex('E3B0C44298FC1C149AFBF4C8996FB924')
SRC = r'PROJECT_ROOT/FirmwareData_user_AF051SF_LENS_B0202_M0301.dat'
OUTDIR = r'PROJECT_ROOT/修正版_v40_CRC修复'

def parse_ufu(data):
    off = 8
    chunks = {}
    while off + 8 <= len(data):
        ln = struct.unpack_from('>I', data, off)[0]
        cc = data[off+4:off+8].decode('latin1')
        chunks[cc] = data[off+8:off+8+ln]
        off += 8 + ln
        if cc == 'DEND': break
    return chunks

def decrypt_fdat(fdat_enc):
    """Decrypt FDAT, return (plaintext, list_of_(data, is_last))"""
    blocks = []
    plain = bytearray()
    for i in range(0, len(fdat_enc), 1024):
        block = fdat_enc[i:i+1024]
        dec = AES.new(KEY, AES.MODE_ECB).decrypt(block)
        size_sf = struct.unpack_from('<H', dec, 2)[0]
        size = size_sf & 0x7FFF
        is_last = (size_sf & 0x8000) != 0
        data = dec[4:4+size]
        blocks.append((data, is_last))
        plain += data
    return plain, blocks

def encrypt_fdat(blocks):
    """Re-encrypt blocks with correct 0xFF padding and checksum"""
    out = bytearray()
    for data, is_last in blocks:
        size_sf = len(data)
        if is_last:
            size_sf |= 0x8000
        block = struct.pack('<H', size_sf) + data
        block = block.ljust(1020, b'\xff')
        checksum = sum(struct.unpack_from('<H', block, i)[0] for i in range(0, len(block), 2)) & 0xFFFF
        block = struct.pack('<H', checksum) + block
        out += AES.new(KEY, AES.MODE_ECB).encrypt(block)
    return bytes(out)

def build(version_major, iris_offsets, label):
    d = open(SRC, 'rb').read()
    chunks = parse_ufu(d)
    
    # Decrypt
    plain, blocks = decrypt_fdat(chunks['FDAT'])
    
    # Modify version number at UDTRFIRM +0x20
    new_ver = (version_major << 8) | 1
    struct.pack_into('<I', plain, 0x20, new_ver)
    
    # Modify iris delays (BIN starts at plaintext offset 0x1F600)
    BIN_START = 0x1F600
    if iris_offsets:
        for bin_off in iris_offsets:
            plain[BIN_START + bin_off] = 0x01
    
    # Recalculate BIN CRC32 -> accsy.sum
    bin_data = bytes(plain[BIN_START:BIN_START+391168])
    new_bin_crc = zlib.crc32(bin_data) & 0xFFFFFFFF
    sum_abs = 0x7F200
    sum_end = plain.index(b'ACCYFIRM.BIN,', sum_abs) + len(b'ACCYFIRM.BIN,')
    fields = bytearray(plain[sum_abs:sum_end]).decode().split(',')
    fields[1] = f'{new_bin_crc:08x}'
    new_sum = ','.join(fields).encode()
    plain[sum_abs:sum_abs+len(new_sum)] = new_sum
    
    # Recalculate UDTRFIRM header CRC32 (+0x08 covers +0x0C to +0x200)
    hdr_crc = zlib.crc32(bytes(plain[0x0C:0x200])) & 0xFFFFFFFF
    struct.pack_into('<I', plain, 0x08, hdr_crc)
    
    # Rebuild blocks from modified plaintext
    # We need to split plaintext back into 1020-byte chunks matching original block boundaries
    new_blocks = []
    pos = 0
    for orig_data, is_last in blocks:
        sz = len(orig_data)
        new_blocks.append((bytes(plain[pos:pos+sz]), is_last))
        pos += sz
    
    # Re-encrypt
    new_fdat = encrypt_fdat(new_blocks)
    
    # Rebuild UFU
    out = bytearray()
    out += b'\x89UFU\r\n\x1a\n'
    out += struct.pack('>I', len(chunks['DATV'])) + b'DATV' + chunks['DATV']
    out += struct.pack('>I', len(chunks['PROV'])) + b'PROV' + chunks['PROV']
    out += struct.pack('>I', len(chunks['UDID'])) + b'UDID' + chunks['UDID']
    out += struct.pack('>I', len(new_fdat)) + b'FDAT' + new_fdat
    
    # DEND CRC32
    dend_crc = zlib.crc32(bytes(out)) & 0xFFFFFFFF
    out += struct.pack('>I', 4) + b'DEND'
    out += struct.pack('>I', dend_crc)
    
    outpath = os.path.join(OUTDIR, label)
    open(outpath, 'wb').write(bytes(out))
    print(f"Built: {label} ({len(out)} bytes)")
    print(f"  Ver=0x{new_ver:04X}, HdrCRC=0x{hdr_crc:08X}, BinCRC=0x{new_bin_crc:08X}, DEND=0x{dend_crc:08X}")
    return outpath

# Build all 4 versions
build(4, None, 'F051_v40_version_only.dat')
build(4, [0x3A44A, 0x3A4A6], 'F051_v41_iris_2pts.dat')
build(4, [0x3A44A, 0x3A4A6, 0x3AB68, 0x3ABC4], 'F051_v42_iris_4pts.dat')
build(4, [0x3A44A, 0x3A4A6, 0x3AB68, 0x3ABC4, 0x4A680, 0x4B0FA, 0x4C992], 'F051_v43_iris_7pts.dat')
