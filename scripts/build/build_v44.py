"""Build v4.4: patches UDTRFIRM header + ASCII string + BIN-internal binary version + iris delays"""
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
    
    # 1. UDTRFIRM header version at +0x20: minor=1, major=version_major
    new_ver = (version_major << 8) | 1
    struct.pack_into('<I', plain, 0x20, new_ver)
    
    # 2. ASCII "0301" -> "0401" at 0x6D960
    plain[0x6D960:0x6D964] = b'0401'
    
    # 3. BIN-internal binary version bytes at 0x6D206 and 0x6D20B
    #    These are the major version bytes (0x03 -> 0x04)
    #    Context: 0x6D205=01, 0x6D206=03, 0x6D20A=01, 0x6D20B=03
    print(f"  BIN internal ver before: 0x6D206={plain[0x6D206]:02X}, 0x6D20B={plain[0x6D20B]:02X}")
    plain[0x6D206] = version_major
    plain[0x6D20B] = version_major
    print(f"  BIN internal ver after:  0x6D206={plain[0x6D206]:02X}, 0x6D20B={plain[0x6D20B]:02X}")
    
    # 4. Iris delays
    BIN_START = 0x1F600
    if iris_offsets:
        for bin_off in iris_offsets:
            plain[BIN_START + bin_off] = 0x01
    
    # 5. Recalculate BIN CRC32
    bin_data = bytes(plain[BIN_START:BIN_START+391168])
    new_bin_crc = zlib.crc32(bin_data) & 0xFFFFFFFF
    sum_abs = 0x7F200
    sum_end = plain.index(b'ACCYFIRM.BIN,', sum_abs) + len(b'ACCYFIRM.BIN,')
    fields = bytearray(plain[sum_abs:sum_end]).decode().split(',')
    fields[1] = f'{new_bin_crc:08x}'
    new_sum = ','.join(fields).encode()
    plain[sum_abs:sum_abs+len(new_sum)] = new_sum
    
    # 6. Recalculate UDTRFIRM header CRC
    hdr_crc = zlib.crc32(bytes(plain[0x0C:0x200])) & 0xFFFFFFFF
    struct.pack_into('<I', plain, 0x08, hdr_crc)
    
    # 7. Rebuild blocks
    new_blocks = []
    pos = 0
    for orig_data, is_last in blocks:
        sz = len(orig_data)
        new_blocks.append((bytes(plain[pos:pos+sz]), is_last))
        pos += sz
    
    # 8. Re-encrypt
    new_fdat = bytearray()
    for data, is_last in new_blocks:
        size_sf = len(data)
        if is_last: size_sf |= 0x8000
        block = struct.pack('<H', size_sf) + data
        block = block.ljust(1020, b'\xff')
        checksum = sum(struct.unpack_from('<H', block, i)[0] for i in range(0, len(block), 2)) & 0xFFFF
        block = struct.pack('<H', checksum) + block
        new_fdat += AES.new(KEY, AES.MODE_ECB).encrypt(block)
    
    # 9. Rebuild UFU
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

build(4, None, 'F051_v44_ver_only.dat')
build(4, [0x3A44A, 0x3A4A6], 'F051_v44_iris.dat')
