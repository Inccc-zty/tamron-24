"""Find all writes to state[0x4C] (0x20006E20) - the fast/slow mode flag.
Also disassemble SysTick handler to find time-based mode switch.
"""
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

# Disassemble around each reference to state base (0x20006DD4)
# These are at literal offsets: 0x33C44, 0x35B88, 0x35DB4, 0x36D90, 0x36F5C, 0x3A538, 0x3A8D8, 0x3CA40, 0x3DE18
# The LDR instruction that uses each literal is at (lit_offset - imm) before it
# Let's just disassemble around each one
for lit_off in [0x33C44, 0x35B88, 0x35DB4, 0x36D90, 0x36F5C, 0x3A538, 0x3CA40, 0x3DE18]:
    # The LDR is before the literal. Search backwards for LDR Rd,[pc,#imm]
    # Just disasm 0x40 bytes before the literal
    start = max(0, lit_off - 0x40)
    print(f"\n=== Near state base literal at 0x{lit_off:05X} ===")
    for i in md.disasm(b[start:lit_off+8], start):
        if i.address <= lit_off + 4:
            print(f"  0x{i.address:05X}: {i.bytes.hex(' '):24s} {i.mnemonic} {i.op_str}")
