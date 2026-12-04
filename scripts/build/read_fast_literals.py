"""Read literals from 0x36F48 to find the RAM address it writes to.
Then disasm 0x3A6D4 to see what it does."""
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

# ldr r0, [pc, #0xc] at 0x36F4C: PC=0x36F50, aligned=0x36F50, +0xC=0x36F5C
addr1 = struct.unpack_from('<I', b, 0x36F5C)[0]
print(f"State struct address: 0x{addr1:08X}")
print(f"  [addr+0x10] = the flag set to 0 or 1")

# ldr r1, [pc, #0x50] at 0x36F54: PC=0x36F58, aligned=0x36F58, +0x50=0x36FA8
addr2 = struct.unpack_from('<I', b, 0x36FA8)[0]
print(f"Arg to 0x3A6D4: 0x{addr2:08X}")

# Disasm 0x3A6D4
md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
print("\n=== 0x3A6D4 (called after setting flag) ===")
for i in md.disasm(b[0x3A6D4:0x3A760], 0x3A6D4):
    print(f"  0x{i.address:05X}: {i.bytes.hex(' '):24s} {i.mnemonic} {i.op_str}")
    if i.mnemonic == 'bx' and 'lr' in i.op_str:
        break
