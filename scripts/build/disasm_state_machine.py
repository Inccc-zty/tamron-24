"""Disassemble around the first few references to state 0x20008314
to understand the state machine."""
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

# Look at first few references: 0x43824, 0x439DC, 0x497E8, 0x49F30
# These are literal pool entries. Find the LDR that uses them.
for lit_off in [0x43824, 0x439DC, 0x497E8, 0x49F30, 0x4A28C]:
    # Search backwards for LDR Rd,[pc,#imm] that references this literal
    # The LDR is at lit_off - imm - 4 (PC offset)
    # Just disasm 0x40 bytes before and after
    start = max(0, lit_off - 0x50)
    print(f"\n=== Around literal 0x{lit_off:05X} ===")
    for i in md.disasm(b[start:lit_off+0x30], start):
        marker = " <-- LITERAL" if i.address <= lit_off < i.address + i.size else ""
        print(f"  0x{i.address:05X}: {i.bytes.hex(' '):24s} {i.mnemonic} {i.op_str}{marker}")
