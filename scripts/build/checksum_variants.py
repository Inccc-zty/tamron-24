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
dec0 = AES.new(KEY, AES.MODE_ECB).decrypt(fdat_enc[0:1024])
stored_sum = struct.unpack_from('<H', dec0, 0)[0]
data = dec0[4:]

print(f"Target sum: 0x{stored_sum:04X}")

# Try CRC16 variants
def crc16(data, poly, init=0x0000, refin=False, refout=False, xorout=0x0000):
    crc = init
    for b in data:
        if refin:
            b = int('{:08b}'.format(b)[::-1], 2)
        crc ^= b << 8
        for _ in range(8):
            crc = (crc << 1) ^ poly if crc & 0x8000 else crc << 1
        crc &= 0xFFFF
    if refout:
        crc = int('{:016b}'.format(crc)[::-1], 2)
    return (crc ^ xorout) & 0xFFFF

# CRC16-IBM/ARC
for poly_name, poly, init, refin, refout, xorout in [
    ("CRC16-IBM", 0x8005, 0x0000, True, True, 0x0000),
    ("CRC16-MODBUS", 0x8005, 0xFFFF, True, True, 0x0000),
    ("CRC16-CCITT", 0x1021, 0xFFFF, False, False, 0x0000),
    ("CRC16-XMODEM", 0x1021, 0x0000, False, False, 0x0000),
    ("CRC16-X25", 0x1021, 0xFFFF, True, True, 0xFFFF),
    ("CRC16-DNP", 0x3D65, 0x0000, True, True, 0xFFFF),
]:
    c = crc16(data, poly, init, refin, refout, xorout)
    match = " <<< MATCH" if c == stored_sum else ""
    print(f"  {poly_name}: 0x{c:04X}{match}")

# Maybe it's sum of all 16-bit words but with different endianness
sum_be = 0
for j in range(0, len(data), 2):
    sum_be += struct.unpack_from('>H', data, j)[0]
sum_be &= 0xFFFF
print(f"  sum(data as BE u16): 0x{sum_be:04X}")

# Maybe it's 32-bit sum truncated?
sum32 = sum(data) & 0xFFFFFFFF
print(f"  sum32 & 0xFFFF: 0x{sum32 & 0xFFFF:04X}")
print(f"  sum32 >> 16:    0x{(sum32>>16)&0xFFFF:04X}")

# Maybe it covers the encrypted block?
enc_sum = sum(fdat_enc[0:1024]) & 0xFFFF
print(f"  sum(encrypted block): 0x{enc_sum:04X}")

# Maybe bytes 0-1 are big endian?
be_sum = struct.unpack_from('>H', dec0, 0)[0]
print(f"  stored sum as BE: 0x{be_sum:04X}")
# and size_flag as BE?
be_sf = struct.unpack_from('>H', dec0, 2)[0]
print(f"  size_flag as BE: 0x{be_sf:04X}")

# Try: maybe it's a simple additive checksum but over encrypted data
# Or maybe the first 4 bytes aren't a checksum at all
# Let's look at what bytes 0-3 actually are across blocks
print("\nFirst 4 bytes of each decrypted block:")
for i in range(5):
    dec = AES.new(KEY, AES.MODE_ECB).decrypt(fdat_enc[i*1024:(i+1)*1024])
    print(f"  Block {i}: {dec[0:4].hex(' ')}")
