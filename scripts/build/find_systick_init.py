"""Find code that loads SysTick RVR literal at 0x2E77C"""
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

# Search for ldr instructions that reference 0x2E77C
# In Thumb-2, ldr rX, [pc, #imm] where PC = addr+4, aligned
# Target = ((addr + 4) & ~3) + imm = 0x2E77C
# So imm = 0x2E77C - ((addr + 4) & ~3)

print("=== Searching for code referencing literal at 0x2E77C ===")
for addr in range(0x2E700, 0x2E780, 2):
    # Try 32-bit Thumb-2 ldr.w
    if addr + 4 <= len(b):
        word = struct.unpack_from('<I', b, addr)[0]
        # ldr.w Rd, [pc, #imm8*4] encoding: 9Fxxx in Thumb-2
        # We'll just disassemble and look for references
        pass

# Better: just disassemble 0x2E700-0x2E7A0
print("\n=== Disassembly 0x2E700-0x2E7A0 ===")
for i in md.disasm(b[0x2E700:0x2E7A0], 0x2E700):
    print(f"  0x{i.address:05X}: {i.bytes.hex(' '):24s} {i.mnemonic} {i.op_str}")
