"""Find the state variable set to 0x0B at boot (0x3B79A) and trace who reads it.
Also look at the boot sequence disassembly in detail."""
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

# Disasm boot sequence around 0x3B790-0x3B7C0
print("=== Boot sequence end (0x3B760-0x3B7E0) ===")
for i in md.disasm(b[0x3B760:0x3B7E0], 0x3B760):
    print(f"  0x{i.address:05X}: {i.bytes.hex(' '):24s} {i.mnemonic} {i.op_str}")

# The state=0x0B write - find the address being written
# At 0x3B79A: str r1,[r0] where r1=0x0B
# Need to trace r0. Let's disasm more context
print("\n=== Boot sequence wider (0x3B6C8-0x3B7C0) ===")
for i in md.disasm(b[0x3B6C8:0x3B7C0], 0x3B6C8):
    print(f"  0x{i.address:05X}: {i.bytes.hex(' '):24s} {i.mnemonic} {i.op_str}")
