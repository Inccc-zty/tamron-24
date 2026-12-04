"""Search for version strings in the correct BIN"""
import struct

BIN = r'PROJECT_ROOT/修正版_v40_CRC修复\v40_只改版本号\FirmwareData_user_AF051SF_LENS_B0202_M0301.dat'

# We need to extract the correct BIN first
# Let's just search the original plaintext
from Crypto.Cipher import AES
KEY = bytes.fromhex('E3B0C44298FC1C149AFBF4C8996FB924')

d = open(BIN, 'rb').read()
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

# Search for version strings
print("=== Searching for version strings in plaintext ===")

# Search for ASCII strings that look like versions
import re
for m in re.finditer(rb'[Vv]?\d{2}\.\d{2}', bytes(plain)):
    s = m.start()
    context = bytes(plain[max(0,s-8):s+12])
    print(f"  offset 0x{s:05X}: {context}")

print()
# Search for "0301" as ASCII
for m in re.finditer(rb'0301', bytes(plain)):
    s = m.start()
    context = bytes(plain[max(0,s-8):s+12])
    print(f"  '0301' at 0x{s:05X}: {context}")

print()
# Search for "AF051" or model strings
for m in re.finditer(rb'AF051|F051|051', bytes(plain)):
    s = m.start()
    context = bytes(plain[max(0,s-4):s+16])
    print(f"  at 0x{s:05X}: {context}")

# Check the BIN specifically (starts at 0x1F600)
bin_data = bytes(plain[0x1F600:0x1F600+391168])
print(f"\n=== In BIN (0x1F600, {len(bin_data)} bytes) ===")
for m in re.finditer(rb'[Vv]?\d{2}\.\d{2}', bin_data):
    s = m.start()
    print(f"  BIN+0x{s:05X} (abs 0x{0x1F600+s:05X}): {bytes(bin_data[max(0,s-8):s+12])}")

for m in re.finditer(rb'0301', bin_data):
    s = m.start()
    print(f"  '0301' at BIN+0x{s:05X} (abs 0x{0x1F600+s:05X}): {bytes(bin_data[max(0,s-8):s+12])}")
