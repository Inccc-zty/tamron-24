import struct
from Crypto.Cipher import AES

KEY = bytes.fromhex('E3B0C44298FC1C149AFBF4C8996FB924')
SRC = r'PROJECT_ROOT/FirmwareData_user_AF051SF_LENS_B0202_M0301.dat'

d = open(SRC, 'rb').read()

# Find FDAT
off = 8
chunks = {}
while off + 8 <= len(d):
    ln = struct.unpack_from('>I', d, off)[0]
    cc = d[off+4:off+8].decode('latin1')
    chunks[cc] = d[off+8:off+8+ln]
    off += 8 + ln
    if cc == 'DEND':
        break

fdat_enc = chunks['FDAT']

# Decrypt first 3 blocks and examine headers
for blk_idx in range(3):
    block = fdat_enc[blk_idx*1024:(blk_idx+1)*1024]
    dec = AES.new(KEY, AES.MODE_ECB).decrypt(block)
    
    stored_sum = struct.unpack_from('<H', dec, 0)[0]
    stored_sf  = struct.unpack_from('<H', dec, 2)[0]
    data = dec[4:]
    
    # Try different checksum algorithms
    sum16 = sum(data) & 0xFFFF
    sum16be = sum(data)  # just for reference
    
    print(f"Block {blk_idx}:")
    print(f"  stored_sum16 (LE u16): 0x{stored_sum:04X}")
    print(f"  stored_size_flag:      0x{stored_sf:04X} (size={stored_sf & 0x7FFF}, bit15={(stored_sf>>15)&1})")
    print(f"  computed sum(data):    0x{sum16:04X}")
    print(f"  data length: {len(data)}")
    
    # Maybe sum includes the size_flag itself?
    alt1 = (sum(data) + stored_sf) & 0xFFFF
    print(f"  sum(data)+size_flag:   0x{alt1:04X}")
    
    # Maybe it's a different byte order?
    # Try sum of data as 16-bit words
    word_sum = 0
    for j in range(0, len(data), 2):
        word_sum += struct.unpack_from('<H', data, j)[0]
    word_sum &= 0xFFFF
    print(f"  sum(data as u16 words): 0x{word_sum:04X}")
    print()

# Also check: maybe the checksum covers bytes 0-1 AND 2-3 too?
# i.e., the checksum is over the entire 1024 block except bytes 0-1
block0 = fdat_enc[0:1024]
dec0 = AES.new(KEY, AES.MODE_ECB).decrypt(block0)
# sum bytes 2-1023
alt2 = sum(dec0[2:]) & 0xFFFF
print(f"sum(dec[2:]) = 0x{alt2:04X}, stored = 0x{struct.unpack_from('<H',dec0,0)[0]:04X}")

# Try CRC16?
def crc16(data, poly=0xA001, init=0):
    crc = init
    for b in data:
        crc ^= b
        for _ in range(8):
            crc = (crc >> 1) ^ poly if (crc & 1) else crc >> 1
    return crc & 0xFFFF

crc_data = crc16(dec0[4:])
print(f"CRC16 over data: 0x{crc_data:04X}")
