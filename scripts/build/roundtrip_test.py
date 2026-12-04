import struct, zlib, os
from Crypto.Cipher import AES

KEY = bytes.fromhex('E3B0C44298FC1C149AFBF4C8996FB924')
SRC = r'PROJECT_ROOT/FirmwareData_user_AF051SF_LENS_B0202_M0301.dat'

d = open(SRC, 'rb').read()
print(f"Original DAT: {len(d)} bytes")

# Parse UFU chunks
off = 8
chunks = {}
while off + 8 <= len(d):
    ln = struct.unpack_from('>I', d, off)[0]
    cc = d[off+4:off+8].decode('latin1')
    chunks[cc] = d[off+8:off+8+ln]
    off += 8 + ln
    if cc == 'DEND':
        break

print(f"Chunks: {list(chunks.keys())}")

# Decrypt FDAT block by block
fdat_enc = chunks['FDAT']
plain = bytearray()
block_info = []
for i in range(0, len(fdat_enc), 1024):
    block = fdat_enc[i:i+1024]
    dec = AES.new(KEY, AES.MODE_ECB).decrypt(block)
    size = struct.unpack_from('<H', dec, 2)[0] & 0x7FFF
    block_info.append((len(plain), size))
    plain += dec[4:4+size]

print(f"Total plaintext: {len(plain)} bytes, {len(block_info)} blocks")
print(f"Block sizes: first={block_info[0]}, last={block_info[-1]}")

# Check size_flag bit15 on last block
last_enc = fdat_enc[(len(block_info)-1)*1024:]
last_dec = AES.new(KEY, AES.MODE_ECB).decrypt(last_enc)
last_sf = struct.unpack_from('<H', last_dec, 2)[0]
print(f"Last block size_flag: 0x{last_sf:04X}, size={last_sf & 0x7FFF}, bit15={(last_sf>>15)&1}")

# Re-encrypt WITHOUT changes
re_enc = bytearray()
for plain_off, size in block_info:
    block_data = bytes(plain[plain_off:plain_off+size])
    block_data = block_data.ljust(1020, b'\x00')
    block = bytearray(1024)
    struct.pack_into('<H', block, 2, size)
    block[4:4+1020] = block_data
    checksum = sum(block[4:]) & 0xFFFF
    struct.pack_into('<H', block, 0, checksum)
    re_enc += AES.new(KEY, AES.MODE_ECB).encrypt(bytes(block))

if bytes(re_enc) == fdat_enc:
    print("\n[OK] Round-trip perfect: re-encrypted FDAT matches original")
else:
    diffs = sum(1 for i in range(len(fdat_enc)) if re_enc[i] != fdat_enc[i])
    first_diff = next(i for i in range(len(fdat_enc)) if re_enc[i] != fdat_enc[i])
    print(f"\n[FAIL] {diffs}/{len(fdat_enc)} bytes differ, first at offset {first_diff}")
    b = first_diff // 1024
    print(f"  Block {b} orig: {fdat_enc[b*1024:b*1024+16].hex()}")
    print(f"  Block {b} new:  {bytes(re_enc[b*1024:b*1024+16]).hex()}")
    
    # Check if we need to preserve bit15 on last block
    if b == len(block_info) - 1:
        print("\n  -> Last block! Need to preserve bit15 flag")
        # Rebuild with bit15 preserved
        re_enc2 = bytearray()
        for idx, (plain_off, size) in enumerate(block_info):
            block_data = bytes(plain[plain_off:plain_off+size]).ljust(1020, b'\x00')
            block = bytearray(1024)
            sf = size
            if idx == len(block_info) - 1:
                sf |= 0x8000  # set bit15 on last block
            struct.pack_into('<H', block, 2, sf)
            block[4:4+1020] = block_data
            checksum = sum(block[4:]) & 0xFFFF
            struct.pack_into('<H', block, 0, checksum)
            re_enc2 += AES.new(KEY, AES.MODE_ECB).encrypt(bytes(block))
        if bytes(re_enc2) == fdat_enc:
            print("  [OK] With bit15 on last block, round-trip is perfect!")
        else:
            d2 = sum(1 for i in range(len(fdat_enc)) if re_enc2[i] != fdat_enc[i])
            print(f"  Still {d2} diffs after bit15 fix")
