import lens_sim as L
import struct
from unicorn import *
from unicorn.arm_const import *

sim = L.LensSim('fw_F051_ver03.bin', verbose=False)
uc = sim.uc
sim.run(max_cycles=1500000)
def rd(a):
    try: return struct.unpack('<I', uc.mem_read(a,4))[0]
    except Exception: return -1
print()
print('class 表 @0x20001C68:')
for i in range(12):
    p = rd(0x20001C68 + i*4)
    print('  class[%d] -> 0x%08X' % (i, p))
    if 0x20000000 <= p < 0x20010000:
        for s in range(16):
            pp = rd(p + s*8); st = rd(p + s*8 + 4)
            if pp or st:
                print('       slot[%2d] ptr=%08X state=%d' % (s, pp, st))
