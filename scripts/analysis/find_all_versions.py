import re
fw = open(r'PROJECT_ROOT/F051_24mm_固件明文镜像_STM32.bin', 'rb').read()

print('=== Strings containing version/ver/build ===')
for m in re.finditer(rb'[\x20-\x7e]{4,}', fw):
    s = m.group().decode('ascii')
    sl = s.lower()
    if 'ver' in sl or 'version' in sl or 'build' in sl or 'rev' in sl:
        print(f'  0x{m.start():06X}: {s}')

print()
print('=== Bytes around 0x2DD60-0x2DD9F ===')
for i in range(0x2DD60, 0x2DDA0, 16):
    hexbytes = ' '.join(f'{b:02X}' for b in fw[i:i+16])
    print(f'  0x{i:06X}: {hexbytes}')

print()
print('=== All 0x03 bytes in 0x2DD00-0x2DE00 with context ===')
for i in range(0x2DD00, 0x2DE00):
    if fw[i] == 0x03:
        context = fw[i-3:i+4]
        print(f'  0x{i:06X}: ...{" ".join(f"{b:02X}" for b in context)}...')

print()
print('=== Search for 0x00030300 pattern (version 3.03 as uint32 LE) ===')
import struct
target = struct.pack('<I', 0x00030300)
pos = 0
while True:
    idx = fw.find(target, pos)
    if idx == -1: break
    print(f'  Found at file offset 0x{idx:06X} (RAM 0x{0x08000000+idx:08X})')
    pos = idx + 1

print()
print('=== Search for "3.0" ASCII string ===')
for pat in [b'3.0', b'V3', b'v3', b'Ver', b'VER']:
    pos = 0
    while True:
        idx = fw.find(pat, pos)
        if idx == -1: break
        context = fw[max(0,idx-4):idx+12]
        print(f'  "{pat.decode()}" at 0x{idx:06X}: {context}')
        pos = idx + 1
