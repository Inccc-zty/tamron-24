import struct
from Crypto.Cipher import AES

KEY = bytes.fromhex('E3B0C44298FC1C149AFBF4C8996FB924')
SRC = r'PROJECT_ROOT/FirmwareData_user_AF051SF_LENS_B0202_M0301.dat'

d = open(SRC, 'rb').read()
off = 8
chunks = {}
while off + 8 <= len(d):
    ln = struct.unpack_from('>I', d, off)[0]
    cc = d[off+4:off+8].decode('latin1')
    chunks[cc] = d[off+8:off+8+ln]
    off += 8 + ln
    if cc == 'DEND': break

fdat_enc = chunks['FDAT']

# Decrypt block 0 and verify checksum algorithm from fwtool
dec0 = AES.new(KEY, AES.MODE_ECB).decrypt(fdat_enc[0:1024])

stored_checksum = struct.unpack_from('<H', dec0, 0)[0]
# _calcSum(data[2:]) = sum of parse16leArr(data[2:]) & 0xFFFF
checksum_data = dec0[2:]
computed = sum(struct.unpack_from('<H', checksum_data, i)[0] for i in range(0, len(checksum_data), 2)) & 0xFFFF

print(f"Stored checksum:   0x{stored_checksum:04X}")
print(f"Computed checksum: 0x{computed:04X}")
print(f"Match: {stored_checksum == computed}")

# Now do proper round-trip
# First, decrypt all blocks
plain_blocks = []
for i in range(0, len(fdat_enc), 1024):
    block = fdat_enc[i:i+1024]
    dec = AES.new(KEY, AES.MODE_ECB).decrypt(block)
    size_sf = struct.unpack_from('<H', dec, 2)[0]
    size = size_sf & 0x7FFF
    is_last = (size_sf & 0x8000) != 0
    plain_blocks.append((dec[4:4+size], is_last))

# Re-encrypt with correct algorithm
re_enc = bytearray()
for idx, (data, is_last) in enumerate(plain_blocks):
    # packBlock: sizeAndEndFlag + data + 0xFF padding
    size_sf = len(data)
    if is_last:
        size_sf |= 0x8000
    block = struct.pack('<H', size_sf) + data
    # Pad to 1020 bytes (4-byte header + 1020 = 1024)
    block = block.ljust(1020, b'\xff')
    # checksum over block[2:] (which is size_sf + data + padding)
    checksum = sum(struct.unpack_from('<H', block, i)[0] for i in range(0, len(block), 2)) & 0xFFFF
    block = struct.pack('<H', checksum) + block
    # AES encrypt
    re_enc += AES.new(KEY, AES.MODE_ECB).encrypt(block)

if bytes(re_enc) == fdat_enc:
    print("\n[OK] Perfect round-trip with 0xFF padding!")
else:
    diffs = sum(1 for i in range(len(fdat_enc)) if re_enc[i] != fdat_enc[i])
    print(f"\n[FAIL] {diffs} bytes still differ")
