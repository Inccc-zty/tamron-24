import struct

data = open('fw_F051_ver03.bin', 'rb').read()
BASE = 0x08000000


def word(va):
    off = va - BASE
    return struct.unpack_from('<I', data, off)[0]


def hd(va, n):
    off = va - BASE
    for i in range(0, n, 16):
        print('0x%08X: %s' % (va + i, ' '.join('%02x' % b for b in data[off + i:off + i + 16])))


print('=== init table 0x080033D0 - 0x080033F6 (entry = rel offset) ===')
for e in range(0x080033D0, 0x080033F6, 4):
    w = word(e)
    tgt = (e + w) & 0xFFFFFFFF
    print('  entry 0x%08X: off=0x%08X -> func 0x%08X %s' % (e, w, tgt, '(thumb OK)' if tgt & 1 else '(EVEN!)'))

print()
print('=== raw bytes 0x080033C0-0x08003410 ===')
hd(0x080033C0, 0x50)
