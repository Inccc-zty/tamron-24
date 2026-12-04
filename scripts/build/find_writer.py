"""Find who writes to motor state 0x20006DD4 (especially offset 0x149 = busy flag)"""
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

# Search for literal 0x20006DD4
target = 0x20006DD4
print(f"=== Literals referencing 0x{target:08X} ===")
refs = []
for addr in range(0, len(b)-4, 4):
    val = struct.unpack_from('<I', b, addr)[0]
    if val == target:
        refs.append(addr)
        print(f"  BIN+0x{addr:05X}")

# For each reference, find the code that uses it
from capstone import *
md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
for ref_addr in refs:
    # The ldr instruction that loads this literal is at a known offset before the literal
    # Search backwards for ldr instructions
    print(f"\n=== Code near literal at 0x{ref_addr:05X} ===")
    start = max(0, ref_addr - 0x200)
    for insn in md.disasm(b[start:ref_addr+4], start):
        if insn.address <= ref_addr:
            # Check if this ldr references our literal
            if 'ldr' in insn.mnemonic and '[pc' in insn.op_str:
                # Check if it loads from ref_addr
                pass
    # Just disassemble around the area
    for insn in md.disasm(b[ref_addr-0x80:ref_addr+4], ref_addr-0x80):
        marker = " <-- LOADS" if insn.address + 4 + 0x100 >= ref_addr and insn.address <= ref_addr else ""
        print(f"  0x{insn.address:05X}: {insn.bytes.hex(' '):24s} {insn.mnemonic} {insn.op_str}{marker}")

# Also search for 0x20006DD0-0x20006DE0 range (state structure base variations)
print(f"\n=== All literals in 0x20006D00-0x20006F00 range ===")
for addr in range(0, len(b)-4, 4):
    val = struct.unpack_from('<I', b, addr)[0]
    if 0x20006D00 <= val <= 0x20006F00:
        print(f"  BIN+0x{addr:05X}: 0x{val:08X}")
