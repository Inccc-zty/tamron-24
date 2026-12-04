"""Find UART peripherals and TX data patterns"""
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

# STM32F303 UART addresses
usarts = {
    0x40013800: 'USART1',
    0x40004400: 'USART2',
    0x40004800: 'USART3',
    0x40004C00: 'UART4',
    0x40005000: 'UART5',
}

print("=== UART references ===")
for addr in range(0, len(b)-4, 4):
    val = struct.unpack_from('<I', b, addr)[0]
    if val in usarts:
        print(f"  BIN+0x{addr:05X}: 0x{val:08X} = {usarts[val]}")

# Also check the literal at 0x33368 and 0x33374
print(f"\nLiteral at 0x33368: 0x{struct.unpack_from('<I', b, 0x33368)[0]:08X}")
print(f"Literal at 0x33374: 0x{struct.unpack_from('<I', b, 0x33374)[0]:08X}")

# Look at what 0x2f2fc does (timer config function called with r4=timer base)
from capstone import *
md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
print("\n=== 0x2f2fc (timer config) first 20 insns ===")
for i in md.disasm(b[0x2f2fc:0x2f3fc], 0x2f2fc):
    print(f"  0x{i.address:05X}: {i.bytes.hex(' '):20s} {i.mnemonic} {i.op_str}")
