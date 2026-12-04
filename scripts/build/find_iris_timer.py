"""Find all STM32 timer peripheral references in firmware"""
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

# STM32F303 timer base addresses
timers = {
    0x40000000: 'TIM2',
    0x40000400: 'TIM3',
    0x40000800: 'TIM4',
    0x40001000: 'TIM6',
    0x40001400: 'TIM7',
    0x40012C00: 'TIM1',
    0x40014000: 'TIM8',
    0x40014400: 'TIM15',
    0x40014800: 'TIM16',
    0x40014C00: 'TIM17',
}

print("=== Timer address references in literal pools ===")
for addr in range(0, len(b)-4, 4):
    val = struct.unpack_from('<I', b, addr)[0]
    if val in timers:
        print(f"  BIN+0x{addr:05X}: 0x{val:08X} = {timers[val]}")

# Also search for RCC clock enable addresses (APB1/APB2)
rcc_addrs = {
    0x40021000: 'RCC',
    0x40021018: 'RCC_APB1ENR',
    0x4002101C: 'RCC_APB2ENR',
}
print("\n=== RCC references ===")
for addr in range(0, len(b)-4, 4):
    val = struct.unpack_from('<I', b, addr)[0]
    if val in rcc_addrs:
        print(f"  BIN+0x{addr:05X}: 0x{val:08X} = {rcc_addrs[val]}")

# GPIO addresses
gpio = {
    0x48000000: 'GPIOA',
    0x48000400: 'GPIOB',
    0x48000800: 'GPIOC',
    0x48000C00: 'GPIOD',
    0x48001000: 'GPIOE',
    0x48001C00: 'GPIOF',
}
print("\n=== GPIO references ===")
for addr in range(0, len(b)-4, 4):
    val = struct.unpack_from('<I', b, addr)[0]
    if val in gpio:
        print(f"  BIN+0x{addr:05X}: 0x{val:08X} = {gpio[val]}")
