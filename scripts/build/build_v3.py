"""Build v4: also update the embedded version string at BIN+0x4E360"""
import struct, zlib, os
from Crypto.Cipher import AES

KEY = bytes.fromhex('E3B0C44298FC1C149AFBF4C8996FB924')
SRC = r'PROJECT_ROOT/FirmwareData_user_AF051SF_LENS_B0202_M0301.dat'
OUTDIR = r'PROJECT_ROOT/修正版_v40_CRC修复'

def build(version_major, iris_offsets, label):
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
    
    # 1. Change UDTRFIRM header version at +0x20
    new_ver = (version_major << 8) | 1
    struct.pack_into('<I', plain, 0x20, new_ver)
    
    # 2. Change embedded version string "0301" -> "0401" at BIN+0x4E360
    # BIN starts at 0x1F600, so absolute offset = 0x1F600 + 0x4E360 = 0x6D960
    ver_str_abs = 0x1F600 + 0x4E360
    old_str = bytes(plain[ver_str_abs:ver_str_abs+4])
    print(f"  Version string at 0x{ver_str_abs:05X}: {old_str}")
    plain[ver_str_abs:ver_str_abs+4] = b'0401'
    
    # 3. Change iris delays
    BIN_START = 0x1F600
    if iris_offsets:
        for bin_off in iris_offsets:
            plain[BIN_START + bin_off] = 0x01
    
    # 4. Recalculate BIN CRC32
    bin_data = bytes(plain[BIN_START:BIN_START+391168])
    new_bin_crc = zlib.crc32(bin_data) & 0xFFFFFFFF
    sum_abs = 0x7F200
    sum_end = plain.index(b'ACCYFIRM.BIN,', sum_abs) + len(b'ACCYFIRM.BIN,')
    fields = bytearray(plain[sum_abs:sum_end]).decode().split(',')
    fields[1] = f'{new_bin_crc:08x}'
    new_sum = ','.join(fields).encode()
    plain[sum_abs:sum_abs+len(new_sum)] = new_sum
    
    # 5. Recalculate UDTRFIRM header CRC
    hdr_crc = zlib.crc32(bytes(plain[0x0C:0x200])) & 0xFFFFFFFF
    struct.pack_into('<I', plain, 0x08, hdr_crc)
    
    # 6. Rebuild blocks
    new_blocks = []
    pos = 0
    for orig_data, is_last in blocks:
        sz = len(orig_data)
        new_blocks.append((bytes(plain[pos:pos+sz]), is_last))
        pos += sz
    
    # 7. Re-encrypt
    new_fdat = bytearray()
    for data, is_last in new_blocks:
        size_sf = len(data)
        if is_last: size_sf |= 0x8000
        block = struct.pack('<H', size_sf) + data
        block = block.ljust(1020, b'\xff')
        checksum = sum(struct.unpack_from('<H', block, i)[0] for i in range(0, len(block), 2)) & 0xFFFF
        block = struct.pack('<H', checksum) + block
        new_fdat += AES.new(KEY, AES.MODE_ECB).encrypt(block)
    
    # 8. Rebuild UFU
    out = bytearray()
    out += b'\x89UFU\r\n\x1a\n'
    for cc, ln in order:
        if cc == 'DEND': continue
        data = chunks[cc]
        if cc == 'FDAT': data = bytes(new_fdat)
        out += struct.pack('>I', len(data)) + cc.encode() + data
    dend_crc = zlib.crc32(bytes(out)) & 0xFFFFFFFF
    out += struct.pack('>I', 4) + b'DEND' + struct.pack('>I', dend_crc)
    
    outpath = os.path.join(OUTDIR, label)
    open(outpath, 'wb').write(bytes(out))
    print(f"Built: {label} ({len(out)} bytes)")
    print(f"  HdrCRC=0x{hdr_crc:08X}, BinCRC=0x{new_bin_crc:08X}, DEND=0x{dend_crc:08X}")

build(4, None, 'F051_v40_version_only.dat')
build(4, [0x3A44A, 0x3A4A6], 'F051_v41_iris_2pts.dat')
build(4, [0x3A44A, 0x3A4A6, 0x3AB68, 0x3ABC4], 'F051_v42_iris_4pts.dat')
build(4, [0x3A44A, 0x3A4A6, 0x3AB68, 0x3ABC4, 0x4A680, 0x4B0FA, 0x4C992], 'F051_v43_iris_7pts.dat')
