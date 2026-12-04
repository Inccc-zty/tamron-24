# -*- coding: utf-8 -*-
"""排查镜头侧拒绝写入的根因：
1) tar 包完整文件列表（找 manifest/签名/校验文件）
2) ACCYFIRM.BIN 内部 CRC/签名字段
3) FDAT 内其他校验
"""
import sys, os, io as _io, tarfile, zlib, hashlib
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from fwtool.sony import fdat

# 解密官方 FDAT
with open(r"FirmwareData_user_AF051SF_LENS_B0202_M0301.dat", 'rb') as f:
    d = f.read()
o = 8
chunks = {}
while o + 8 <= len(d):
    L = int.from_bytes(d[o:o+4], 'big')
    c = d[o+4:o+8]
    chunks[c] = d[o+8:o+8+L]
    o += 8 + L
_, dec = fdat.decryptFdat(_io.BytesIO(chunks[b'FDAT']))
dec.seek(0)
ff = fdat.readFdat(_io.BytesIO(dec.read()))

print("=== FDAT 结构 ===")
print("model:", ff.model, "region:", ff.region, "version:", ff.version)
print("firmware:", ff.firmware.offset, ff.firmware.size if hasattr(ff.firmware,'size') else '?')
if hasattr(ff, 'fs') and ff.fs:
    print("fs:", ff.fs.offset, getattr(ff.fs,'size','?'))

ff.firmware.seek(0)
fw_tar = ff.firmware.read()
print("\n=== tar 包完整文件列表 ===")
tin = tarfile.open(fileobj=_io.BytesIO(fw_tar), mode='r:')
for m in tin.getmembers():
    print(f"  {m.name}  size={m.size}  type={m.type}")

# 提取每个文件，检查非 BIN 文件（可能是 manifest/签名）
print("\n=== 各文件内容检查 ===")
for m in tin.getmembers():
    if not m.isfile():
        continue
    data = tin.extractfile(m).read()
    if m.name.endswith('ACCYFIRM.BIN'):
        print(f"\n--- {m.name} ({len(data)}B) ---")
        # 检查末尾 64 字节
        print("末尾 64 字节:")
        tail = data[-64:]
        for i in range(0, 64, 16):
            b = tail[i:i+16]
            h = ' '.join('%02x'%x for x in b)
            a = ''.join(chr(x) if 32<=x<127 else '.' for x in b)
            print(f"  +{len(data)-64+i:06x}: {h}  {a}")
        # 计算整个 BIN 的 CRC32
        crc = zlib.crc32(data) & 0xFFFFFFFF
        print(f"CRC32(整个BIN): 0x{crc:08x}")
        # 检查末尾 4 字节是否是 CRC（尝试各种长度）
        for trim in [0, 4, 8, 12, 16]:
            body = data[:len(data)-trim] if trim else data
            c = zlib.crc32(body) & 0xFFFFFFFF
            tail4 = int.from_bytes(data[len(data)-trim:len(data)-trim+4],'little') if trim else None
        # 搜索 BIN 里是否内嵌了 CRC（找一个值 = CRC32(其余部分)）
    else:
        print(f"\n--- {m.name} ({len(data)}B) ---")
        # 可能是 manifest/签名，打印内容
        if len(data) < 2000:
            try:
                print(data.decode('utf-8'))
            except:
                for i in range(0, min(256,len(data)),16):
                    b=data[i:i+16]; h=' '.join('%02x'%x for x in b); a=''.join(chr(x) if 32<=x<127 else '.' for x in b)
                    print(f"  0x{i:04x}: {h}  {a}")
        else:
            print("  (大文件，头128B)")
            for i in range(0,128,16):
                b=data[i:i+16]; h=' '.join('%02x'%x for x in b); a=''.join(chr(x) if 32<=x<127 else '.' for x in b)
                print(f"  0x{i:04x}: {h}  {a}")
