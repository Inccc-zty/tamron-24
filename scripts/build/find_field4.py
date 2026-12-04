"""Find what 0xE4DD (field[4]) checksums"""
import struct, zlib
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

fdat = chunks['FDAT']
plain = bytearray()
for i in range(0, len(fdat), 1024):
    dec = AES.new(KEY, AES.MODE_ECB).decrypt(fdat[i:i+1024])
    size = struct.unpack_from('<H', dec, 2)[0] & 0x7FFF
    plain += dec[4:4+size]

bin_data = bytes(plain[0x1F600:0x1F600+391168])
target = 0xE4DD

# Try CRC16 variants
def crc16(data, poly, init=0, refin=False, xorout=0):
    crc = init
    for b in data:
        if refin:
            b = int('{:08b}'.format(b)[::-1], 2)
        crc ^= b << 8
        for _ in range(8):
            crc = (crc << 1) ^ poly if crc & 0x8000 else crc << 1
        crc &= 0xFFFF
    return crc ^ xorout

print(f"Target: 0x{target:04X}")
print()

# CRC16 over entire BIN
for name, poly, init, refin, xorout in [
    ("CCITT-FALSE", 0x1021, 0xFFFF, False, 0),
    ("XMODEM", 0x1021, 0, False, 0),
    ("X25", 0x1021, 0xFFFF, True, 0xFFFF),
    ("MODBUS", 0x8005, 0xFFFF, True, 0),
    ("IBM/ARC", 0x8005, 0, True, 0),
    ("DNP", 0x3D65, 0, True, 0xFFFF),
]:
    c = crc16(bin_data, poly, init, refin, xorout)
    m = " <<< MATCH" if c == target else ""
    print(f"  {name}: 0x{c:04X}{m}")

# Maybe it's not over the whole BIN, but over a portion
# field[3] = 0x1A4 = 420. Maybe it checksums first 420 bytes?
print(f"\nfield[3] = 0x{0x1A4:X} = {0x1A4}")
for length in [0x1A4, 0x200, 0x400, 0x800, 0x1000]:
    for name, poly, init, refin, xorout in [
        ("CCITT", 0x1021, 0xFFFF, False, 0),
        ("XMODEM", 0x1021, 0, False, 0),
        ("X25", 0x1021, 0xFFFF, True, 0xFFFF),
    ]:
        c = crc16(bin_data[:length], poly, init, refin, xorout)
        if c == target:
            print(f"  MATCH! first {length} bytes, {name}: 0x{c:04X}")

# Maybe it's a simple sum
s16 = sum(struct.unpack_from('<H', bin_data, i)[0] for i in range(0, len(bin_data), 2)) & 0xFFFF
print(f"\nSum of all u16 LE: 0x{s16:04X}")
s8 = sum(bin_data) & 0xFFFF
print(f"Sum of all bytes: 0x{s8:04X}")

# Maybe it's CRC16 over the tar header or something else
# Try over the tar (394752 bytes)
tar_data = bytes(plain[0x1F200:0x1F200+394752])
for name, poly, init, refin, xorout in [
    ("CCITT", 0x1021, 0xFFFF, False, 0),
    ("XMODEM", 0x1021, 0, False, 0),
]:
    c = crc16(tar_data, poly, init, refin, xorout)
    print(f"  Tar {name}: 0x{c:04X}")

# Maybe field[4] is just a timestamp or build ID, not a checksum
# field[3] = 0x1A4 could be a offset or size
# Let's check: what's at BIN offset 0x1A4?
print(f"\nBIN[0x1A4:0x1B4]: {bin_data[0x1A4:0x1B4].hex(' ')}")
