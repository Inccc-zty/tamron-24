"""Disassemble around speed calc callers to identify which motor"""
from capstone import *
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

fdat = chunks['FDAT']
plain = bytearray()
for i in range(0, len(fdat), 1024):
    dec = AES.new(KEY, AES.MODE_ECB).decrypt(fdat[i:i+1024])
    size = struct.unpack_from('<H', dec, 2)[0] & 0x7FFF
    plain += dec[4:4+size]

BIN_START = 0x1F600
b = bytes(plain[BIN_START:])
md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)

# Pair 1: 0x4A340 (slow) and 0x4A46A (fast)
print("=== Pair 1 slow: 0x4A320-0x4A380 ===")
for i in md.disasm(b[0x4A320:0x4A380], 0x4A320):
    print(f"  0x{i.address:05X}: {i.bytes.hex(' '):24s} {i.mnemonic} {i.op_str}")

print("\n=== Pair 1 fast: 0x4A440-0x4A4A0 ===")
for i in md.disasm(b[0x4A440:0x4A4A0], 0x4A440):
    print(f"  0x{i.address:05X}: {i.bytes.hex(' '):24s} {i.mnemonic} {i.op_str}")

# Pair 2: 0x4AAA0 (slow) and 0x4AB8C (fast)
print("\n=== Pair 2 slow: 0x4AA80-0x4AAE0 ===")
for i in md.disasm(b[0x4AA80:0x4AAE0], 0x4AA80):
    print(f"  0x{i.address:05X}: {i.bytes.hex(' '):24s} {i.mnemonic} {i.op_str}")

print("\n=== Pair 2 fast: 0x4AB60-0x4ABC0 ===")
for i in md.disasm(b[0x4AB60:0x4ABC0], 0x4AB60):
    print(f"  0x{i.address:05X}: {i.bytes.hex(' '):24s} {i.mnemonic} {i.op_str}")
