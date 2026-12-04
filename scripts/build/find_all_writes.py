"""Search ALL writes to cmd_buf (0x200080D8) and find any write to offset 0xB or 0xD"""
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

# Search for literal loads of 0x200080D8 (the cmd buffer address)
# In Thumb, this would be: ldr rX, [pc, #imm]
# The literal pool contains 0xD8 80 00 20 (little-endian)
target = b'\xd8\x80\x00\x20'
pos = 0
print("=== References to cmd_buf (0x200080D8) ===")
while True:
    pos = b.find(target, pos)
    if pos == -1: break
    # This is a literal pool entry. Find the LDR that references it.
    # The LDR PC-relative instruction would be somewhere before this address.
    # Look for the instruction that uses this literal.
    print(f"  Literal 0x200080D8 stored at file offset 0x{pos:05X}")
    pos += 1

# Now let's look at the buffer init function and iris move function
# to understand exactly what bytes are set in the 14-byte packet
print("\n=== 0x3A844 buffer init (full) ===")
for i in md.disasm(b[0x3A844:0x3A8B6], 0x3A844):
    print(f"  0x{i.address:05X}: {i.bytes.hex(' '):24s} {i.mnemonic} {i.op_str}")

# Also check what the normal iris move writes
print("\n=== 0x3A7D0 iris move direct (full) ===")
for i in md.disasm(b[0x3A7D0:0x3A844], 0x3A7D0):
    print(f"  0x{i.address:05X}: {i.bytes.hex(' '):24s} {i.mnemonic} {i.op_str}")
