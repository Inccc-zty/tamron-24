"""Find the state variable set to 0x0B at 0x3B79A.
Literal at 0x3BAE8 (PC=0x3B798, +0x350).
Then find all reads/writes to this address."""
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

# Literal at 0x3BAE8
state_addr = struct.unpack_from('<I', b, 0x3BAE8)[0]
print(f"State variable address: 0x{state_addr:08X}")

# Also find the delay constant r6 at 0x3B72A
# ldr.w r6, [pc, #0x3b4] at 0x3B72A. PC = 0x3B72A+4 = 0x3B72E, aligned = 0x3B72C. +0x3b4 = 0x3BAE0
delay_val = struct.unpack_from('<I', b, 0x3BAE0)[0]
print(f"Delay loop count (r6): {delay_val}")

# Find all references to state_addr in the binary
target = struct.pack('<I', state_addr)
pos = 0
print(f"\n=== Literal references to 0x{state_addr:08X} ===")
while True:
    pos = b.find(target, pos)
    if pos == -1: break
    print(f"  At file offset 0x{pos:05X}")
    pos += 1

# Also search for the state being read/compared
# The state is a 32-bit value at [state_addr]
# Common patterns: ldr rX, [pc, #imm] -> cmp rX, #imm
# Let's just list all literal references and disasm around them
print("\n=== All writes to state ===")
# Search for str rX, [rY] where rY was loaded from state_addr literal
# We'll look for the pattern: ldr rN, [pc, #imm] where literal = state_addr
# followed by str Rx, [rN]
from capstone import *
md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)

# Find all ldr instructions that load state_addr
for lit_pos in range(0, len(b)-4, 2):
    val = struct.unpack_from('<I', b, lit_pos)[0]
    if val == state_addr:
        # This is a literal pool entry. The LDR instruction is somewhere before it.
        # Disasm 0x20 bytes after to see what happens with the loaded value
        print(f"\n--- Literal at 0x{lit_pos:05X} ---")
        # The LDR that uses this literal: PC = lit_pos - (offset from instruction)
        # Just disasm around the literal
        start = max(0, lit_pos - 0x30)
        for i in md.disasm(b[start:lit_pos+0x20], start):
            marker = ""
            if i.address <= lit_pos < i.address + i.size:
                marker = " <-- LITERAL"
            print(f"  0x{i.address:05X}: {i.bytes.hex(' '):24s} {i.mnemonic} {i.op_str}{marker}")
