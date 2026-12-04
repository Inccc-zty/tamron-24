"""Disassemble 0x2E5B0 and find what it does"""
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

print("=== Step GPIO toggle function 0x2E5B0 ===")
for i in md.disasm(b[0x2E5B0:0x2E640], 0x2E5B0):
    print(f"  0x{i.address:05X}: {i.bytes.hex(' '):24s} {i.mnemonic} {i.op_str}")

# Also find all references to other timers
print("\n=== All timer peripheral references ===")
timers = {
    0x40012C00: "TIM1", 0x40000000: "TIM2", 0x40000400: "TIM3",
    0x40000800: "TIM4", 0x40001000: "TIM6", 0x40001400: "TIM7",
    0x40014000: "TIM15", 0x40014400: "TIM16", 0x40014800: "TIM17",
}
for addr in range(0, len(b)-4, 2):
    hw = struct.unpack_from('<H', b, addr)[0]
    if 0x4800 <= hw <= 0x4FFF:
        rt = (hw >> 8) & 7
        imm = (hw & 0xFF) * 4
        lit_addr = ((addr + 4) & ~3) + imm
        if lit_addr + 4 <= len(b):
            val = struct.unpack_from('<I', b, lit_addr)[0]
            if val in timers:
                print(f"  0x{addr:05X}: ldr r{rt}, ={timers[val]} (0x{val:08X})")
