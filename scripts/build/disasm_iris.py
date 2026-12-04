"""Disassemble around the iris motor function at 0x3A442 to find actual speed control"""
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
bin_data = bytes(plain[BIN_START:])

# Dump bytes around 0x3A400 - 0x3AB00 (the iris function area)
print("=== Hex dump around iris function (0x3A400 - 0x3AB00) ===")
for addr in range(0x3A400, 0x3AB00, 16):
    hexpart = ' '.join(f'{bin_data[addr+i]:02x}' for i in range(16))
    print(f"  0x{addr:05X}: {hexpart}")

# Also look for timer-related patterns
# STM32 TIM registers: ARR at offset 0x2C, PSC at 0x28
# Look for LDR (load) instructions with immediate values that could be timer periods
# Also look for the two "fast" vs "slow" speed constants
print("\n=== Looking for delay/speed constants near iris code ===")
# Common speed values for stepper timers
for addr in range(0x3A000, 0x3B000, 2):
    hw = struct.unpack_from('<H', bin_data, addr)[0]
    # LDR Rd, [PC, #imm] - Thumb literal pool load
    # 0x4800-0x4FFF range
    if 0x4800 <= hw <= 0x4FFF:
        reg = (hw >> 8) & 7
        imm = (hw & 0xFF) * 4
        # The literal pool address = (PC & ~3) + 4 + imm
        lit_addr = ((addr + 4) & ~3) + imm
        if lit_addr < len(bin_data) - 4:
            val = struct.unpack_from('<I', bin_data, lit_addr)[0]
            if 0x10000000 <= val <= 0x40020000:  # likely peripheral address
                pass  # peripheral address, skip
            elif 1 <= val <= 0x1000:  # likely a delay/timer value
                print(f"  0x{addr:05X}: LDR R{reg}, [PC,#{imm}] -> 0x{val:X} (at 0x{lit_addr:X})")
