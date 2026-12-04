"""Compare iris-related functions between F050 and F051"""
f051 = open(r'PROJECT_ROOT/F051_24mm_固件明文镜像_STM32.bin', 'rb').read()
f050 = open(r'PROJECT_ROOT/其他镜头固件\F050_20mm_STM32.bin', 'rb').read()

# Key addresses to compare
regions = [
    (0x3A7CC, 0x3A844, "iris move direct (0x3A7CC-0x3A844)"),
    (0x3A844, 0x3A8B6, "buffer init (0x3A844-0x3A8B6)"),
    (0x3A8B6, 0x3A900, "speed calc (0x3A8B6-0x3A900)"),
    (0x3A4DE, 0x3A530, "iris step move (0x3A4DE-0x3A530)"),
    (0x3A53C, 0x3A630, "focus motor func (0x3A53C-0x3A630)"),
    (0x37E48, 0x37F00, "UART send (0x37E48-0x37F00)"),
    (0x4AAA0, 0x4AAD8, "Pair2 slow iris path (0x4AAA0-0x4AAD8)"),
]

for start, end, name in regions:
    b1 = f051[start:end]
    b2 = f050[start:end]
    if b1 == b2:
        print(f"IDENTICAL: {name}")
    else:
        diffs = [(i, b1[i], b2[i]) for i in range(len(b1)) if b1[i] != b2[i]]
        print(f"\nDIFFERS: {name} ({len(diffs)} bytes differ)")
        for off, v1, v2 in diffs:
            print(f"  0x{start+off:05X}: F051=0x{v1:02X} F050=0x{v2:02X}")
