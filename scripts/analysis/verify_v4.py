import sys, io, struct, zlib, tarfile
sys.path.insert(0, r'PROJECT_ROOT/')
from fwtool.sony import fdat

ufu = open(r'PROJECT_ROOT/更新固件_Ver04_光圈提速\FirmwareData_Ver04.dat', 'rb').read()
print(f"UFU size: {len(ufu)}, magic: {ufu[:8]}")

chunks = {}
off = 8
while off < len(ufu):
    L = struct.unpack_from(">I", ufu, off)[0]
    c = ufu[off+4:off+8]
    d = ufu[off+8:off+8+L]
    chunks[c] = d
    off += 8 + L

print(f"Chunks: {list(chunks.keys())}")
_, dec = fdat.decryptFdat(io.BytesIO(chunks[b"FDAT"]))
ff = fdat.readFdat(io.BytesIO(dec.read()))
ff.firmware.seek(0)
tar_data = ff.firmware.read()

tin = tarfile.open(fileobj=io.BytesIO(tar_data), mode="r:")
for m in tin.getmembers():
    if m.name.endswith("ACCYFIRM.BIN"):
        fw = tin.extractfile(m).read()
        print(f"\nACCYFIRM.BIN: {len(fw)} bytes")
        print(f"  CRC32: 0x{zlib.crc32(fw)&0xFFFFFFFF:08X}")
        print(f"  Version @0x2DD84: {fw[0x2DD84:0x2DD90].hex()}")
        print(f"  Delay @0x3A44A: 0x{fw[0x3A44A]:02X}")
        print(f"  Delay @0x3A4A6: 0x{fw[0x3A4A6]:02X}")
        print(f"  0x2DD82 (should be 0x04): 0x{fw[0x2DD82]:02X}")
    if m.name.endswith("accsy.sum"):
        s = tin.extractfile(m).read().decode()
        print(f"\naccsy.sum: {s.strip()}")
tin.close()
