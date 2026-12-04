"""Search for USART2 baud rate configuration.
USART2 base = 0x40004400, BRR at offset 0x08 = 0x40004408.
Also search for any writes to 0x400044xx registers."""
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

# Search for literal values pointing to USART2 registers
# USART2 base = 0x40004400
# BRR = 0x40004408
print("=== Searching for literals referencing 0x400044xx ===")
for i in range(0, len(b)-4, 4):
    val = struct.unpack_from('<I', b, i)[0]
    if 0x40004400 <= val <= 0x40004418:
        # Found a literal, find what instruction uses it
        print(f"\n  Literal at 0x{i:05X}: 0x{val:08X}")
        # Find LDR instructions that load from this area
        # Look nearby for code
        for j in range(max(0, i-200), min(len(b)-4, i+4), 2):
            hw = struct.unpack_from('<H', b, j)[0]
            # LDR Rd, [pc, #imm]
            if (hw & 0xF800) == 0x4800:
                rd = (hw >> 8) & 7
                imm = (hw & 0xFF) * 4
                pc = (j + 4) & ~3
                target = pc + imm
                if target == i:
                    print(f"    Referenced by 0x{j:05X}: ldr r{rd}, [pc, #0x{imm:x}]")

# Also look at 0x32E36 (USART2 clock enable) to see if it sets baud rate
print("\n=== 0x32E36 (USART2 clock/init) ===")
for i in md.disasm(b[0x32E36:0x32E80], 0x32E36):
    print(f"  0x{i.address:05X}: {i.bytes.hex(' '):20s} {i.mnemonic} {i.op_str}")

print("\n=== 0x32E46 (USART2 disable) ===")
for i in md.disasm(b[0x32E46:0x32E90], 0x32E46):
    print(f"  0x{i.address:05X}: {i.bytes.hex(' '):20s} {i.mnemonic} {i.op_str}")
