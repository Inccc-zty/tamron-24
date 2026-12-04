"""Read vector table and find reset handler + main loop"""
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
md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)

# Vector table
sp = struct.unpack_from('<I', b, 0)[0]
reset = struct.unpack_from('<I', b, 4)[0]
print(f"SP: 0x{sp:08X}")
print(f"Reset: 0x{reset:08X} (Thumb bit={reset & 1})")
reset_addr = reset & ~1

# Disassemble reset handler
print(f"\n=== Reset handler at 0x{reset_addr:05X} ===")
for i in md.disasm(b[reset_addr:reset_addr+0x100], reset_addr):
    print(f"  0x{i.address:05X}: {i.bytes.hex(' '):20s} {i.mnemonic} {i.op_str}")
