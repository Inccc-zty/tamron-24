"""Examine BIN header for embedded checksums/signatures"""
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

# 1. BIN header - first 256 bytes
print("=== BIN first 256 bytes ===")
for i in range(0, 256, 16):
    hexpart = ' '.join(f'{b:02x}' for b in bin_data[i:i+16])
    asc = ''.join(chr(b) if 32 <= b < 127 else '.' for b in bin_data[i:i+16])
    print(f"  0x{i:04X}: {hexpart}  {asc}")

# 2. BIN last 128 bytes (might have trailer/checksum)
print("\n=== BIN last 128 bytes ===")
for i in range(len(bin_data)-128, len(bin_data), 16):
    hexpart = ' '.join(f'{b:02x}' for b in bin_data[i:i+16])
    asc = ''.join(chr(b) if 32 <= b < 127 else '.' for b in bin_data[i:i+16])
    print(f"  0x{i:06X}: {hexpart}  {asc}")

# 3. Look for STM32 vector table pattern
# First word = initial SP (should be RAM top, e.g. 0x20000000 + size)
# Second word = reset handler (should be in flash, e.g. 0x08000001)
sp = struct.unpack_from('<I', bin_data, 0)[0]
reset = struct.unpack_from('<I', bin_data, 4)[0]
print(f"\n=== Vector table ===")
print(f"  Initial SP: 0x{sp:08X}")
print(f"  Reset handler: 0x{reset:08X}")

# 4. Search for CRC32-like values in the BIN header area
# STM32 embedded bootloader often checks a CRC at a known offset
# Try: CRC of first N bytes, stored somewhere
print(f"\n=== Checking STM32 FLASH signature ===")
# The BIN might be loaded at 0x08000000
# Vector table at 0x08000000
# Some STM32 bootloaders check a CRC at the end of flash

# 5. Look for known patterns
# Search for "TAMRON", "F051", "AF051", "ACCY" strings
import re
for pat in [b'TAMRON', b'F051', b'AF051', b'ACCY', b'STM32', b'VER', b'version', b'FIRM']:
    idx = bin_data.find(pat)
    if idx >= 0:
        ctx = bin_data[max(0,idx-8):idx+len(pat)+24]
        print(f"  '{pat.decode()}' at 0x{idx:06X}: {ctx}")

# 6. Check if there's a secondary header after vector table
# Sometimes there's a metadata block
print(f"\n=== BIN at 0x800-0x900 (possible metadata) ===")
for i in range(0x800, 0x900, 16):
    hexpart = ' '.join(f'{b:02x}' for b in bin_data[i:i+16])
    asc = ''.join(chr(b) if 32 <= b < 127 else '.' for b in bin_data[i:i+16])
    print(f"  0x{i:04X}: {hexpart}  {asc}")
