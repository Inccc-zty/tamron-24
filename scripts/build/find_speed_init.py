"""Find calls to 0x3A8B6 by disassembling in chunks"""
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

# Disassemble in chunks and find BL to 0x3A8B6
targets = [0x3A8B6, 0x3A8B7, 0x37E48, 0x37E49]
print("=== Calls to speed calc and UART send ===")
for chunk_start in range(0, len(b), 0x1000):
    chunk = b[chunk_start:chunk_start+0x1000]
    for ins in md.disasm(chunk, chunk_start):
        if ins.mnemonic == 'bl':
            try:
                target = int(ins.op_str.replace('#', ''), 16)
                if target in targets:
                    print(f"  0x{ins.address:05X}: bl 0x{target:X}")
            except:
                pass
