import struct

fw = open(r'PROJECT_ROOT/F051_24mm_固件明文镜像_STM32.bin', 'rb').read()

# Search for references to version address 0x0802DD84 (and nearby)
for addr in [0x0802DD80, 0x0802DD84, 0x0802DD85, 0x0802DD88, 0x0802DD8C]:
    target = struct.pack('<I', addr)
    pos = 0
    refs = []
    while True:
        idx = fw.find(target, pos)
        if idx == -1: break
        refs.append(idx)
        pos = idx + 1
    print(f'Refs to 0x{addr:08X}: {[hex(r) for r in refs]}')

# Also search for literal address references in Thumb code
# ADR/LDR instructions that load 0x0802DD84
# LDR Rd, [PC, #imm] loads from a literal pool
# Search for any 32-bit value that points near 0x2DD80
print()
print('Searching for pointers to 0x0802DDxx region:')
for i in range(0, len(fw)-4, 2):
    val = struct.unpack_from('<I', fw, i)[0]
    if 0x0802DD00 <= val <= 0x0802DE00:
        print(f'  0x{i:06X}: -> 0x{val:08X}')
