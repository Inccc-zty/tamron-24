import struct

orig = open(r'PROJECT_ROOT/FirmwareData_user_AF051SF_LENS_B0202_M0301.dat', 'rb').read()
off = 8
while off < len(orig):
    L = struct.unpack_from('>I', orig, off)[0]
    c = orig[off+4:off+8]
    d = orig[off+8:off+8+L]
    print(f'Chunk {c}: {L} bytes')
    if c in (b'DATV', b'PROV'):
        print(f'  hex: {d.hex()}')
        print(f'  uint32 BE: 0x{struct.unpack(">I", d)[0]:08X}')
        print(f'  uint32 LE: 0x{struct.unpack("<I", d)[0]:08X}')
    elif c == b'UDID':
        print(f'  hex: {d.hex()}')
        # Try to decode as ASCII
        printable = ''.join(chr(b) if 32 <= b < 127 else '.' for b in d)
        print(f'  ascii: {printable}')
    elif c == b'DEND':
        print(f'  hex: {d.hex()}')
        print(f'  uint32 BE: 0x{struct.unpack(">I", d)[0]:08X}')
    off += 8 + L
