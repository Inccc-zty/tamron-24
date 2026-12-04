"""Precisely find the flag address in 0x3A442 and trace who writes it"""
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

# Re-disassemble 0x3A442 carefully
print("=== 0x3A442 full disassembly ===")
for i in md.disasm(b[0x3A442:0x3A510], 0x3A442):
    print(f"  0x{i.address:05X}: {i.bytes.hex(' '):24s} {i.mnemonic} {i.op_str}")
    # Resolve literal loads
    if i.mnemonic == 'ldr' and '[pc' in i.op_str:
        # Extract offset
        import re
        m = re.search(r'#(0x[0-9a-f]+)', i.op_str)
        if m:
            imm = int(m.group(1), 16)
            lit_addr = ((i.address + 4) & ~3) + imm
            if lit_addr + 4 <= len(b):
                val = struct.unpack_from('<I', b, lit_addr)[0]
                print(f"         ; -> literal at 0x{lit_addr:05X} = 0x{val:08X}")

# Also look at what's at 0x2E544 (near 0x20006F30 reference)
print("\n=== Code around 0x2E540 (references 0x20006F30) ===")
for i in md.disasm(b[0x2E520:0x2E5B0], 0x2E520):
    print(f"  0x{i.address:05X}: {i.bytes.hex(' '):24s} {i.mnemonic} {i.op_str}")
