"""Read full vector table and find IRQ handlers"""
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

# Read vector table (first 128 entries = 512 bytes)
print("=== Vector Table ===")
names = ['SP', 'Reset', 'NMI', 'HardFault', 'MemManage', 'BusFault', 'UsageFault',
         'Reserved7', 'Reserved8', 'Reserved9', 'Reserved10', 'SVCall', 'Reserved12',
         'Reserved13', 'PendSV', 'SysTick']
for i in range(48):  # 16 system exceptions + 32 IRQs
    val = struct.unpack_from('<I', b, i*4)[0]
    if val != 0:
        name = names[i] if i < len(names) else f'IRQ{i-16}'
        addr = val & ~1
        print(f"  [{i:2d}] {name:15s}: 0x{val:08X} -> BIN+0x{addr:05X}")

# STM32F303 IRQ names (IRQ0 starts at vector index 16)
stm32_irqs = [
    'WWDG', 'PVD', 'TAMPER', 'RTC_WKUP', 'FLASH', 'RCC', 'EXTI0', 'EXTI1',
    'EXTI2', 'EXTI3', 'EXTI4', 'DMA1_Channel1', 'DMA1_Channel2', 'DMA1_Channel3',
    'DMA1_Channel4', 'DMA1_Channel5', 'DMA1_Channel6', 'DMA1_Channel7',
    'ADC1_2', 'USB_HP_CAN', 'USB_LP_CAN', 'CAN_RX2', 'CAN_TX', 'EXTI9_5',
    'TIM1_BRK', 'TIM1_UP', 'TIM1_TRG_COM', 'TIM1_CC', 'TIM2', 'TIM3', 'TIM4',
    'I2C1_EV', 'I2C1_ER', 'I2C2_EV', 'I2C2_ER', 'SPI1', 'SPI2', 'USART1',
    'USART2', 'USART3', 'EXTI15_10', 'RTCAlarm', 'USBWakeUp', 'TIM8_BRK',
    'TIM8_UP', 'TIM8_TRG_COM', 'TIM8_CC', 'ADC3'
]

print("\n=== Non-zero IRQ handlers ===")
for i in range(16, 48):
    val = struct.unpack_from('<I', b, i*4)[0]
    if val != 0:
        irq_name = stm32_irqs[i-16] if (i-16) < len(stm32_irqs) else f'IRQ{i-16}'
        addr = val & ~1
        print(f"  {irq_name:20s}: 0x{val:08X} -> BIN+0x{addr:05X}")
