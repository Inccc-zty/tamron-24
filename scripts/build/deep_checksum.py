"""Deep analysis of accsy.sum structure and SuppData_File.dat"""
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

# Decrypt
fdat = chunks['FDAT']
plain = bytearray()
for i in range(0, len(fdat), 1024):
    dec = AES.new(KEY, AES.MODE_ECB).decrypt(fdat[i:i+1024])
    size = struct.unpack_from('<H', dec, 2)[0] & 0x7FFF
    plain += dec[4:4+size]

# 1. Print accsy.sum raw bytes
sum_abs = 0x7F200
print("=== accsy.sum raw ===")
raw = bytes(plain[sum_abs:sum_abs+100])
print(f"Hex: {raw.hex(' ')}")
print(f"Text: {raw}")

# Parse fields
text = bytes(plain[sum_abs:sum_abs+100]).split(b'\x00')[0].decode()
fields = text.split(',')
for i, f in enumerate(fields):
    print(f"  field[{i}] = {f}")

# 2. Check SuppData_File.dat
print("\n=== SuppData_File.dat ===")
sd = chunks.get('DEND', b'')  # not in chunks
# It's in the EXE zip, not in UFU. Let's check local file
import os
sdpath = r'PROJECT_ROOT/SuppData_File.dat'
if os.path.exists(sdpath):
    sd = open(sdpath, 'rb').read()
    print(f"Size: {len(sd)} bytes")
    print(f"Hex: {sd.hex(' ')}")
else:
    print("Not found locally")

# 3. Verify: what does field[3] (0x1a4) and field[4] (0xe4dd) mean?
# Try: CRC16 of BIN?
bin_data = bytes(plain[0x1F600:0x1F600+391168])

# Try various checksums of the BIN
print("\n=== BIN checksums ===")
print(f"  CRC32: 0x{zlib.crc32(bin_data) & 0xFFFFFFFF:08X} (field[1])")

# Sum of all bytes
s = sum(bin_data)
print(f"  Sum bytes: 0x{s & 0xFFFF:04X} (low 16), 0x{(s>>16)&0xFFFF:04X} (high 16)")

# CRC16
def crc16(data, poly=0x1021, init=0):
    crc = init
    for b in data:
        crc ^= b << 8
        for _ in range(8):
            crc = (crc << 1) ^ poly if crc & 0x8000 else crc << 1
        crc &= 0xFFFF
    return crc

print(f"  CRC16-CCITT: 0x{crc16(bin_data):04X}")
print(f"  field[3] = 0x{int(fields[3],16):08X}")
print(f"  field[4] = 0x{int(fields[4],16):08X}")

# 4. Look at the tar headers around accsy.sum
print("\n=== Tar context around accsy.sum ===")
tar_start = 0x1F200
# Find accsy.sum in tar
idx = bytes(plain).find(b'accsy.sum', tar_start)
if idx > 0:
    print(f"  Found at offset 0x{idx:X}")
    print(f"  Context: {bytes(plain[idx-100:idx+50])}")

# 5. What about the UDTRFIRM header - are there fields we're missing?
print("\n=== Full UDTRFIRM header (first 128 bytes) ===")
for i in range(0, 128, 16):
    hexpart = ' '.join(f'{b:02x}' for b in plain[i:i+16])
    print(f"  0x{i:04X}: {hexpart}")
