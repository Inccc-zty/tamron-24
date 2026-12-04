data = open('F051_明文FDAT_UDTRFIRM.bin','rb').read()
print('=== FDAT header 0x00-0x80 ===')
for i in range(0, 0x80, 16):
    hexbytes = ' '.join(f'{data[j]:02x}' for j in range(i, i+16))
    ascii_str = ''.join(chr(data[j]) if 32 <= data[j] < 127 else '.' for j in range(i, i+16))
    print(f'{i:04x}: {hexbytes}  |{ascii_str}|')

print()
import re
for m in re.finditer(rb'[0-9]\.[0-9]{2}', data[:0x200]):
    print(f'  ASCII ver @0x{m.start():x}: {data[m.start():m.start()+4]}')

print()
print('Version bytes:')
for off in range(0x18, 0x40):
    b = data[off]
    ch = chr(b) if 32 <= b < 127 else '.'
    print(f'  [0x{off:02x}] = 0x{b:02x} ({ch})')
