import struct, zlib

# Read the original UFU and extract UDID chunk
ufu = open(r'PROJECT_ROOT/FirmwareData_user_AF051SF_LENS_B0202_M0301.dat', 'rb').read()

print(f"UFU size: {len(ufu)}")
print(f"Magic: {ufu[:8]}")

off = 8
while off < len(ufu):
    L = struct.unpack_from(">I", ufu, off)[0]
    c = ufu[off+4:off+8]
    d = ufu[off+8:off+8+L]
    print(f"\nChunk: {c.decode('ascii', errors='replace')}, length={L}")
    if c == b"UDID":
        print(f"  UDID data ({len(d)} bytes):")
        for i in range(0, len(d), 16):
            h = ' '.join(f'{b:02X}' for b in d[i:i+16])
            a = ''.join(chr(b) if 32<=b<127 else '.' for b in d[i:i+16])
            print(f'    0x{i:04X}: {h}  {a}')
    elif c == b"DATV" or c == b"PROV":
        print(f"  Data: {d.hex()}")
    off += 8 + L
