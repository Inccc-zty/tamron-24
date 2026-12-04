"""Search for all references to RAM flag 0x20006F1D and find what sets it"""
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

# Search for literal 0x20006F1D anywhere in BIN
target = 0x20006F1D
print(f"=== Searching for literal 0x{target:08X} ===")
for addr in range(0, len(b)-4, 4):
    val = struct.unpack_from('<I', b, addr)[0]
    if val == target:
        print(f"  Found at BIN+0x{addr:05X} (plaintext 0x{addr+BIN_START:05X})")

# Also search for nearby addresses (0x20006F00-0x20007000)
print(f"\n=== RAM range 0x20006F00-0x20007000 literals ===")
for addr in range(0, len(b)-4, 4):
    val = struct.unpack_from('<I', b, addr)[0]
    if 0x20006F00 <= val <= 0x20007000:
        print(f"  BIN+0x{addr:05X}: 0x{val:08X}")

# Search for the step function target 0x200080D8 and state 0x20007A14
for target_name, target_val in [("step_target", 0x200080D8), ("step_state", 0x20007A14)]:
    print(f"\n=== Literals for {target_name} (0x{target_val:08X}) ===")
    for addr in range(0, len(b)-4, 4):
        val = struct.unpack_from('<I', b, addr)[0]
        if val == target_val:
            print(f"  BIN+0x{addr:05X}")
