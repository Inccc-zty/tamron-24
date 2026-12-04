import sys, io
sys.path.insert(0, r'PROJECT_ROOT/')
from fwtool.sony import fdat

# Read original plain FDAT
plain = open(r'PROJECT_ROOT/F051_明文FDAT_UDTRFIRM.bin', 'rb').read()
buf = io.BytesIO(plain)
ff = fdat.readFdat(buf)

# Get original tar
ff.firmware.seek(0)
orig_tar = ff.firmware.read()

# Get modified tar from our built UFU
ufu = open(r'PROJECT_ROOT/更新固件_Ver05_bootver\FirmwareData_Ver05.dat', 'rb').read()
import struct
off = 8
chunks = {}
while off < len(ufu):
    L = struct.unpack_from(">I", ufu, off)[0]
    c = ufu[off+4:off+8]
    d = ufu[off+8:off+8+L]
    chunks[c] = d
    off += 8 + L

# Decrypt FDAT
_, dec2 = fdat.decryptFdat(io.BytesIO(chunks[b"FDAT"]))
ff2 = fdat.readFdat(io.BytesIO(dec2.read()))
ff2.firmware.seek(0)
new_tar = ff2.firmware.read()

print(f"Original tar: {len(orig_tar)} bytes")
print(f"New tar: {len(new_tar)} bytes")
print(f"Same size: {len(orig_tar) == len(new_tar)}")

# Find differences
diffs = []
for i in range(min(len(orig_tar), len(new_tar))):
    if orig_tar[i] != new_tar[i]:
        diffs.append((i, orig_tar[i], new_tar[i]))

print(f"\nTotal differences: {len(diffs)}")
for off, old, new in diffs:
    # Determine which file this offset belongs to
    if 1024 <= off < 1024 + 391168:
        file_off = off - 1024
        region = f"ACCYFIRM.BIN+0x{file_off:X}"
    elif 393216 <= off < 393216 + 77:
        file_off = off - 393216
        region = f"accsy.sum+0x{file_off:X}"
    else:
        region = f"tar header/other+0x{off:X}"
    print(f"  tar+0x{off:06X} ({region}): 0x{old:02X} -> 0x{new:02X}")
