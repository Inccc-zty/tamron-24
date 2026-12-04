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

# For block 0, try: does sum of ALL 1024 bytes = 0?
dec0 = AES.new(KEY, AES.MODE_ECB).decrypt(fdat_enc[0:1024])
total_sum = sum(dec0) & 0xFFFF
print(f"sum(all 1024 bytes) & 0xFFFF = 0x{total_sum:04X}")

# As 16-bit words
word_sum = 0
for i in range(0, 1024, 2):
    word_sum += struct.unpack_from('<H', dec0, i)[0]
word_sum &= 0xFFFF
print(f"sum(all 1024 bytes as LE u16) & 0xFFFF = 0x{word_sum:04X}")

# What if checksum makes the whole block sum to 0?
# Then stored_sum should be such that sum(block) = 0
# sum(block) = sum(bytes 0-1) + sum(bytes 2-3) + sum(data)
# If sum(bytes 0-1) stored, and we want total = 0:
# stored_bytes_01 = -(sum(bytes 2-3) + sum(data)) & 0xFFFF
target = -(struct.unpack_from('<H', dec0, 2)[0] + sum(dec0[4:])) & 0xFFFF
print(f"Expected if total=0: 0x{target:04X}, actual: 0x{struct.unpack_from('<H',dec0,0)[0]:04X}")

# Maybe it's computed over the encrypted data?
# The encrypted block is AES(key, plaintext). Maybe checksum is over ciphertext?
enc0 = fdat_enc[0:1024]
enc_sum = sum(enc0) & 0xFFFF
print(f"\nsum(encrypted block bytes) & 0xFFFF = 0x{enc_sum:04X}")
enc_word_sum = 0
for i in range(0, 1024, 2):
    enc_word_sum += struct.unpack_from('<H', enc0, i)[0]
enc_word_sum &= 0xFFFF
print(f"sum(encrypted block as LE u16) & 0xFFFF = 0x{enc_word_sum:04X}")

# Wait - maybe the "4 byte header" isn't part of the decrypted data at all
# Maybe the encryption is: first 4 bytes are NOT encrypted (plaintext header)
# and only bytes 4-1023 are AES encrypted?
# Let me check: if we look at the raw encrypted block, are bytes 0-3 the same as decrypted?
print(f"\nRaw enc block bytes 0-3: {fdat_enc[0:4].hex(' ')}")
print(f"Dec block bytes 0-3:     {dec0[0:4].hex(' ')}")

# They're different, so the whole block IS encrypted.
# But maybe the 4-byte "header" is actually at a different offset within the decrypted data?

# Let me look at what fwtool actually does. Check if fwtool.py is local
import os
fwtool_paths = [
    r'PROJECT_ROOT/fwtool.py',
    r'PROJECT_ROOT/fwtool',
]
for p in fwtool_paths:
    if os.path.exists(p):
        print(f"\nFound: {p}")
