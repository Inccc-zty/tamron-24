"""Find ALL callers of 0x37E48 (UART send).
Check what r1 (parameter) they pass."""
from capstone import *
import struct
from Crypto.Cipher import AES

KEY = bytes.fromhex('E3B0C44298FC1C149AFBF4C8996FB924')
SRC = r'PROJECT_ROOT/FirmwareData_user_AF051SF_LENS_B0202_M0301.dat'

d = open(SRC, 'rb').read()
off = 8
chunks = {}
while off + 8 <= len(d):
    ln = struct.unpack_from('>I', d, off)[0]
    cc = d[off+4:off+8].decode('latin1')
    chunks[cc] = d[off+8:off+8+ln]
    off += 8 + ln
    if cc == 'DEND': break

fdat = chunks['FDAT']
plain = bytearray()
for i in range(0, len(fdat), 1024):
    dec = AES.new(KEY, AES.MODE_ECB).decrypt(fdat[i:i+1024])
    size = struct.unpack_from('<H', dec, 2)[0] & 0x7FFF
    plain += dec[4:4+size]

BIN_START = 0x1F600
b = bytes(plain[BIN_START:])
md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)

print("=== All callers of 0x37E48 ===")
for i in range(0, len(b)-4, 2):
    hw = struct.unpack_from('<H', b, i)[0]
    if (hw & 0xF800) == 0xF000:
        hw2 = struct.unpack_from('<H', b, i+2)[0]
        if (hw2 & 0xD000) == 0xD000:
            imm11 = hw & 0x7FF
            imm11h = hw2 & 0x7FF
            offset = (imm11h << 12) | (imm11 << 1)
            if imm11h & 0x400:
                offset = offset - (1 << 23)
            tgt = (i + 4 + offset) & 0xFFFFFFFF
            if tgt == 0x37E48:
                # Look backwards for movs r1, #imm
                ctx_start = max(0, i-12)
                print(f"\n  Call at BIN+0x{i:05X}:")
                for ins in md.disasm(b[ctx_start:i+4], ctx_start):
                    m = " <-- BL" if ins.address == i else ""
                    print(f"    0x{ins.address:05X}: {ins.bytes.hex(' '):20s} {ins.mnemonic} {ins.op_str}{m}")
