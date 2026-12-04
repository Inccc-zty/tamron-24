import struct, re

fw = open(r'PROJECT_ROOT/F051_24mm_固件明文镜像_STM32.bin', 'rb').read()

print('Searching for version patterns 00 03 ?? 00:')
for i in range(len(fw)-3):
    if fw[i] == 0x00 and fw[i+1] == 0x03 and fw[i+3] == 0x00:
        print(f'  0x{i:06X}: {fw[i]:02X} {fw[i+1]:02X} {fw[i+2]:02X} {fw[i+3]:02X}')

print()
print('Searching for ASCII Ver/ver:')
for m in re.finditer(rb'[Vv][Ee][Rr][._]?[0-9]', fw):
    s = fw[m.start():m.start()+20]
    print(f'  0x{m.start():06X}: {s}')

# Also look at the area around 0x2DD80 in detail
print()
print('Detailed hex at 0x2DD70-0x2DDB0:')
for i in range(0x2DD70, 0x2DDB0, 16):
    h = ' '.join(f'{fw[i+j]:02X}' for j in range(16))
    a = ''.join(chr(fw[i+j]) if 32 <= fw[i+j] < 127 else '.' for j in range(16))
    print(f'  {i:06X}: {h}  {a}')
