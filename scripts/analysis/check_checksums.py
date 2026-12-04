import zlib, struct

fw = open(r'PROJECT_ROOT/F051_24mm_固件明文镜像_STM32.bin', 'rb').read()

# Original accsy.sum fields
# 0,b01c5095,0005f800,000001a4,0000e4dd,000003e8,root,root,-1,-1,ACCYFIRM.BIN,
# field[1] = b01c5095 (CRC32)
# field[2] = 0005f800 (size)
# field[3] = 000001a4 (mode)
# field[4] = 0000e4dd
# field[5] = 000003e8 = 1000

# Compute various checksums
crc32 = zlib.crc32(fw) & 0xFFFFFFFF
print(f"CRC32: 0x{crc32:08X} (expected: b01c5095)")

# CRC16 variants
def crc16_ccitt(data, init=0xFFFF):
    crc = init
    for b in data:
        crc ^= b << 8
        for _ in range(8):
            if crc & 0x8000:
                crc = (crc << 1) ^ 0x1021
            else:
                crc = crc << 1
            crc &= 0xFFFF
    return crc

def crc16_ansi(data, init=0x0000):
    crc = init
    for b in data:
        crc ^= b
        for _ in range(8):
            if crc & 1:
                crc = (crc >> 1) ^ 0xA001
            else:
                crc = crc >> 1
    return crc

print(f"CRC16-CCITT (0xFFFF): 0x{crc16_ccitt(fw):04X}")
print(f"CRC16-CCITT (0x0000): 0x{crc16_ccitt(fw, 0x0000):04X}")
print(f"CRC16-ANSI: 0x{crc16_ansi(fw):04X}")

# Simple sum16
s = sum(fw) & 0xFFFF
print(f"Sum16: 0x{s:04X}")

# Sum32
s32 = sum(fw) & 0xFFFFFFFF
print(f"Sum32: 0x{s32:08X}")

# Adler32
adler = zlib.adler32(fw) & 0xFFFFFFFF
print(f"Adler32: 0x{adler:08X}")

# What is 0xe4dd?
print(f"\n0xe4dd = {0xe4dd} decimal")
print(f"0x3e8 = {0x3e8} decimal")

# Maybe field[4] is a timestamp? 
# 0xe4dd = 58589 seconds
import datetime
print(f"\n0xe4dd as Unix timestamp: {datetime.datetime.utcfromtimestamp(0xe4dd)}")

# What if it's mtime in some custom format?
# Try: seconds since 2022-01-01?
epoch = datetime.datetime(2022, 1, 1).timestamp()
print(f"0xe4dd seconds from 2022-01-01: {datetime.datetime.fromtimestamp(epoch + 0xe4dd)}")

# Try field[5] = 1000
print(f"\nfield[5] = 1000. Could this be version 1.0? Or some parameter?")

# What about the firmware tail?
print(f"\n=== Firmware tail (last 256 bytes) ===")
tail = fw[-256:]
for i in range(0, 256, 16):
    off = len(fw) - 256 + i
    h = ' '.join(f'{b:02X}' for b in tail[i:i+16])
    a = ''.join(chr(b) if 32<=b<127 else '.' for b in tail[i:i+16])
    print(f'  0x{off:06X}: {h}  {a}')
