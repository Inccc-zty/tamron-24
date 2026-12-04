"""独立复核 v22 成品：重新解密 -> 与原版逐字节 diff -> 反汇编确认补丁指令合法"""
import struct, zlib, os
from Crypto.Cipher import AES

KEY = bytes.fromhex('E3B0C44298FC1C149AFBF4C8996FB924')
ORIG = r'PROJECT_ROOT/完整资料汇总\FirmwareData_user_AF051SF_LENS_B0202_M0301.dat'
NEW = r'PROJECT_ROOT/完整资料汇总\成品_v22\FirmwareData_user_AF051SF_LENS_B0202_M2201.dat'
BIN_START = 0x1F600


def load(path):
    d = open(path, 'rb').read()
    assert d[:8] == b'\x89UFU\r\n\x1a\n', 'bad UFU magic'
    off, chunks, order = 8, {}, []
    while off + 8 <= len(d):
        ln = struct.unpack_from('>I', d, off)[0]
        cc = d[off + 4:off + 8].decode('latin1')
        chunks[cc] = d[off + 8:off + 8 + ln]
        order.append((cc, ln))
        off += 8 + ln
        if cc == 'DEND':
            break
    # DEND CRC 覆盖 DEND 之前的所有字节
    dend = struct.unpack('>I', d[-4:])[0]
    assert zlib.crc32(d[:-12]) == dend, 'DEND CRC mismatch'
    plain = bytearray()
    for i in range(0, len(chunks['FDAT']), 1024):
        dec = AES.new(KEY, AES.MODE_ECB).decrypt(chunks['FDAT'][i:i + 1024])
        size = struct.unpack_from('<H', dec, 2)[0] & 0x7FFF
        plain += dec[4:4 + size]
    return plain, order, dend


po, oo, do_ = load(ORIG)
pn, on, dn = load(NEW)
print(f'UFU 结构一致: {oo == on}   长度 {len(po)} / {len(pn)}')
print(f'DEND CRC 原 {do_:08X} -> 新 {dn:08X}  (各自自校验通过)')

# --- 1. 版本号三处
print('\n[1] 版本号')
for label, off, n in [('UDTRFIRM+0x20', 0x20, 4), ('ASCII@0x6D960', 0x6D960, 4),
                      ('bin@0x6D206', 0x6D206, 1), ('bin@0x6D20B', 0x6D20B, 1)]:
    print(f'  {label:16s} {po[off:off+n].hex()} -> {pn[off:off+n].hex()}')

# --- 2. 三层 CRC 自洽
print('\n[2] CRC 自洽')
bin_new = bytes(pn[BIN_START:BIN_START + 391168])
sum_abs = 0x7F200
sum_end = pn.index(b'ACCYFIRM.BIN,', sum_abs) + len(b'ACCYFIRM.BIN,')
sumtxt = pn[sum_abs:sum_end].decode()
crc_field = sumtxt.split(',')[1]
print(f'  accsy.sum 记录 CRC = {crc_field}')
print(f'  实际 BIN CRC32     = {zlib.crc32(bin_new) & 0xFFFFFFFF:08x}   '
      f'{"OK" if crc_field == f"{zlib.crc32(bin_new)&0xFFFFFFFF:08x}" else "FAIL"}')
hc = struct.unpack_from("<I", pn, 0x08)[0]
print(f'  UDTRFIRM 头 CRC    = {hc:08x}   实际 {zlib.crc32(bytes(pn[0x0C:0x200]))&0xFFFFFFFF:08x}   '
      f'{"OK" if hc == zlib.crc32(bytes(pn[0x0C:0x200]))&0xFFFFFFFF else "FAIL"}')

# --- 3. 全量 diff
print('\n[3] 明文全量差异（应只有下列字节）')
diffs = [i for i in range(min(len(po), len(pn))) if po[i] != pn[i]]
print(f'  共 {len(diffs)} 字节不同')
grouped, run = [], [diffs[0]]
for x in diffs[1:]:
    if x == run[-1] + 1:
        run.append(x)
    else:
        grouped.append(run); run = [x]
grouped.append(run)
for g in grouped:
    a, b = g[0], g[-1]
    tag = ''
    if BIN_START <= a < BIN_START + 391168:
        tag = f'  <- BIN+0x{a-BIN_START:X} (addr 0x{0x08000000+a-BIN_START:08X})'
    print(f'  0x{a:06X}-0x{b:06X} ({len(g):3d}B)  {po[a:b+1].hex()} -> {pn[a:b+1].hex()}{tag}')

# --- 4. 补丁点确认
print('\n[4] 补丁点确认')
for off, exp in [(0x36526, '40f2e731'), (0x3653A, '40f2e731'),
                 (0x3A44A, '0428'), (0x3A4A6, '0428')]:
    got = bytes(pn[BIN_START + off:BIN_START + off + len(exp) // 2]).hex()
    print(f'  BIN+0x{off:05X}  {got}  {"OK" if got == exp else "FAIL 期望 " + exp}')

# --- 5. 导出补丁后 BIN 供 radare2 复核
outbin = r'C:\f051re\v22_patched.bin'
open(outbin, 'wb').write(bytes(pn[BIN_START:BIN_START + 391168]))
print(f'\n已导出补丁后 BIN: {outbin}  (供 radare2 反汇编复核)')
