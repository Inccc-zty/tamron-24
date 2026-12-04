"""Read literal addresses used by GPIO/peripheral write functions"""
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

def read_lit(addr):
    """Read 32-bit literal at given BIN offset"""
    return struct.unpack_from('<I', b, addr)[0]

# 0x7CC: ldr.w r1, [pc, #0x8e8]
# PC = 0x7CC + 4 = 0x7D0, aligned to 4 = 0x7D0
# Literal addr = 0x7D0 + 0x8E8 = 0x10B8
lit_addr = 0x10B8
val = read_lit(lit_addr)
print(f"0x7C4 base literal at 0x{lit_addr:05X}: 0x{val:08X}")

# Also check other literals
# 0x7E8: ldr.w r3, [pc, #0x8ac]
# PC = 0x7E8 + 4 = 0x7EC, aligned = 0x7EC
# Literal = 0x7EC + 0x8AC = 0x1098
lit_addr2 = 0x1098
val2 = read_lit(lit_addr2)
print(f"0x7DC base literal at 0x{lit_addr2:05X}: 0x{val2:08X}")

# 0x7FE: ldr.w r3, [pc, #0x8bc]
# PC = 0x7FE + 4 = 0x802, aligned = 0x802
# Literal = 0x802 + 0x8BC = 0x10BE
lit_addr3 = 0x10BE
val3 = read_lit(lit_addr3)
print(f"0x7FC base literal at 0x{lit_addr3:05X}: 0x{val3:08X}")

# Let's also check what the SysTick handler's literals are
# 0x2C20: ldr r1, [pc, #0xb0] -> PC=0x2C24, lit=0x2C24+0xB0=0x2CD4
print(f"\nSysTick 0x2C20 literal at 0x2CD4: 0x{read_lit(0x2CD4):08X}")
# 0x2C32: ldr r1, [pc, #0xa0] -> PC=0x2C36, lit=0x2C36+0xA0=0x2CD6
print(f"SysTick 0x2C32 literal at 0x2CD6: 0x{read_lit(0x2CD6):08X}")
# 0x2C3C: ldr r1, [pc, #0x98] -> PC=0x2C40, lit=0x2C40+0x98=0x2CD8
print(f"SysTick 0x2C3C literal at 0x2CD8: 0x{read_lit(0x2CD8):08X}")
# 0x2C3E: ldr r0, [pc, #0x9c] -> PC=0x2C42, lit=0x2C42+0x9C=0x2CDE
print(f"SysTick 0x2C3E literal at 0x2CDE: 0x{read_lit(0x2CDE):08X}")

# Known STM32F303 peripheral bases
periphs = {
    0x40010000: 'TIM6',
    0x40001400: 'TIM7',
    0x40000800: 'TIM4',
    0x40000400: 'TIM3',
    0x40000000: 'TIM2',
    0x40012C00: 'TIM1',
    0x40014000: 'TIM8',
    0x40013800: 'USART1',
    0x40004400: 'USART2',
    0x40004800: 'USART3',
    0x48000000: 'GPIOA',
    0x48000400: 'GPIOB',
    0x48000800: 'GPIOC',
    0x48000C00: 'GPIOD',
    0x48001000: 'GPIOE',
    0x48001400: 'GPIOF',
}

for name, addr in [("0x7C4 base", val), ("0x7DC base", val2), ("0x7FC base", val3)]:
    # Check if it's a peripheral
    closest = min(periphs.keys(), key=lambda x: abs(addr-x))
    diff = addr - closest
    print(f"  {name}: 0x{addr:08X} -> closest {periphs.get(closest, '?')} +0x{diff:X}")
