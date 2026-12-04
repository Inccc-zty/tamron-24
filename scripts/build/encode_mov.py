"""Encode mov.w r2, #0x40 for Thumb-2"""
from capstone import *
from keystone import *

md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
ks = Ks(KS_ARCH_ARM, KS_MODE_THUMB)

# What we have: mov.w r2, #0x100
old_code = bytes.fromhex('4ff48072')
for i in md.disasm(old_code, 0):
    print(f"OLD: {i.bytes.hex(' ')} = {i.mnemonic} {i.op_str}")

# What we want: mov.w r2, #0x40
new_asm = "mov.w r2, #0x40"
encoding, count = ks.asm(new_asm, addr=0x3A878)
new_bytes = bytes(encoding)
print(f"NEW: {new_bytes.hex(' ')} = {new_asm} ({len(new_bytes)} bytes)")

# Verify
for i in md.disasm(new_bytes, 0):
    print(f"VERIFY: {i.bytes.hex(' ')} = {i.mnemonic} {i.op_str}")
