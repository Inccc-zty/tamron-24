"""Check raw bytes at reset vector and disassemble"""
import struct
from Crypto.Cipher import AES
from capstone import *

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

BIN_START = 0x1F600
b = bytes(plain[BIN_START:])

# Raw bytes at 0x3450
print(f"Bytes at 0x3450: {b[0x3450:0x3470].hex(' ')}")

md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
md.detail = False

# Try disassembling from 0x3450
code = b[0x3450:0x3550]
print(f"\nDisassembling {len(code)} bytes from 0x3450:")
count = 0
for i in md.disasm(code, 0x3450):
    print(f"  0x{i.address:05X}: {i.bytes.hex(' '):20s} {i.mnemonic} {i.op_str}")
    count += 1
    if count > 40: break
