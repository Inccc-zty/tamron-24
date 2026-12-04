"""Fix literal addresses and identify what 0x7C4/0x7DC/0x7FC write to"""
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

# Read raw bytes at key locations
for addr in [0x10B8, 0x10BC, 0x1098]:
    val = struct.unpack_from('<I', b, addr)[0]
    print(f"0x{addr:05X}: 0x{val:08X}")

# 0x7C4: r0=0x26 -> writes to [0xE000E280 + 1*4]
# 0xE000E284 - what is this?
# On Cortex-M4:
# NVIC ISER: 0xE000E100
# NVIC ICER: 0xE000E180
# NVIC ISPR: 0xE000E200
# NVIC ICPR: 0xE000E280  <-- THIS!
# 0xE000E280 = ICPR0 (Interrupt Clear-Pending Register 0)
# 0xE000E284 = ICPR1

print("\n0xE000E280 = NVIC ICPR0 (Clear Pending)")
print("0xE000E284 = NVIC ICPR1")
print("So 0x7C4 clears pending interrupt for IRQ 6 (ISER1 bit 6 = IRQ 38? No...)")

# Wait: r0=0x26=38
# r0 & 0x1F = 6 (bit within register)
# r0 >> 5 = 1 (which register)
# ICPR1 at 0xE000E284, bit 6 = IRQ 38 (32 + 6 = 38)
print("r0=38: clears pending for IRQ 38")

# What is IRQ 38 on STM32F303?
# IRQ 0 = WWDG
# IRQ 38 = USART1 (let me count)
irqs = ['WWDG','PVD','TAMPER','RTC_WKUP','FLASH','RCC','EXTI0','EXTI1','EXTI2','EXTI3',
        'EXTI4','DMA1_CH1','DMA1_CH2','DMA1_CH3','DMA1_CH4','DMA1_CH5','DMA1_CH6','DMA1_CH7',
        'ADC1_2','USB_HP','USB_LP','CAN_RX2','CAN_TX','EXTI9_5','TIM1_BRK','TIM1_UP',
        'TIM1_TRG_COM','TIM1_CC','TIM2','TIM3','TIM4','I2C1_EV','I2C1_ER','I2C2_EV','I2C2_ER',
        'SPI1','SPI2','USART1','USART2','USART3']
if 38 < len(irqs):
    print(f"IRQ 38 = {irqs[38]}")
else:
    print(f"IRQ 38 out of range")

# Now check 0x7DC/0x7FC
# 0x7E8 literal at 0x1098: 0xE000ED18 = SHPR3
# 0x7FE literal at 0x10BC: let me read it
val_7fc = struct.unpack_from('<I', b, 0x10BC)[0]
print(f"\n0x7FC base at 0x10BC: 0x{val_7fc:08X}")
# This is written by 0x7DC for positive r0
# It writes r2 (which is r1 << 4) as a byte to [val_7fc + r4]
# r4 = sign_extended(r0) & 0xF
# r2 = r1 << 4 where r1 is the function argument

# This looks like it's setting interrupt priority!
# 0xE000ED18 = SHPR3 (System Handler Priority Register 3)
# The other address might be SHPR2 or similar
print(f"0xE000ED18 = SHPR3 (SysTick priority at byte 12, PendSV at byte 15)")
