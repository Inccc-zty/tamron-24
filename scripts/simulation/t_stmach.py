"""反复驱动电机命令状态机, 记录完整状态转移 + pack 次数 + 倒计时递减"""
import struct
import lens_sim as L
from unicorn import *
from unicorn.arm_const import *

sim = L.LensSim('fw_F051_ver03.bin', verbose=False, inject_iris=False)
uc = sim.uc
ST = 0x20007874
CNT = {}
def hk(a, nm):
    def cb(u, addr, size, user): CNT[nm] = CNT.get(nm,0)+1
    uc.hook_add(UC_HOOK_CODE, cb, begin=a, end=a)
for a,nm in [(0x08037E48,'pack'),(0x0804970A,'exec')]:
    hk(a,nm)
wc = []
def hw(u, access, a, size, v, user):
    if ST+0x3C <= a < ST+0x40: wc.append((u.reg_read(UC_ARM_REG_PC), v))
uc.hook_add(UC_HOOK_MEM_WRITE, hw, begin=ST+0x3C, end=ST+0x40)

uc.reg_write(UC_ARM_REG_MSP, struct.unpack('<I', sim.fw[0:4])[0])
uc.reg_write(UC_ARM_REG_PC, 0x08003450)
uc.reg_write(UC_ARM_REG_XPSR, 0)
def step(n=2000):
    pc=uc.reg_read(UC_ARM_REG_PC)
    try: uc.emu_start(pc|1,0,0,n)
    except UcError as e:
        if e.errno not in (UC_ERR_READ_UNMAPPED,UC_ERR_WRITE_UNMAPPED,UC_ERR_FETCH_UNMAPPED): return False
    sim.cycles+=n; sim._refresh_devices(); sim._motor_progress()
    sim.vtick += 1
    try: uc.mem_write(L.TICK_VAR, struct.pack('<I', sim.vtick))
    except Exception: pass
    return True
def to_safe():
    for i in range(150):
        pc=uc.reg_read(UC_ARM_REG_PC)
        if 0x0802E40E<=pc<=0x0802E43A: return pc
        if not step(1000): break
    return uc.reg_read(UC_ARM_REG_PC)
def call_fn(t, ret):
    uc.reg_write(UC_ARM_REG_LR, ret|1); uc.reg_write(UC_ARM_REG_PC, t|1)
for i in range(60):
    if not step(2000): break
pc=to_safe()
FAKE=0x20001E80
obj=bytearray(0x20)
struct.pack_into('<H',obj,0x04,0x1000); struct.pack_into('<H',obj,0x06,0x1000)
struct.pack_into('<H',obj,0x0E,7)
uc.mem_write(FAKE,bytes(obj)); uc.mem_write(0x20001DE0, struct.pack('<I',1))
uc.reg_write(UC_ARM_REG_R0, FAKE)
call_fn(0x0803BED6, 0x0802E43A); step(15000)

uc.mem_write(ST+0x50, bytes([1]))
seq = []
for k in range(60):
    pc = to_safe()
    if not (0x0802E40E <= pc <= 0x0802E43A):
        print('离开主循环 @k=%d PC=0x%08X' % (k, pc)); break
    call_fn(0x0804959A, pc)
    step(4000)
    st = uc.mem_read(ST+0x50,1)[0]
    cd = struct.unpack('<i', uc.mem_read(ST+0x3C, 4))[0]
    seq.append((k, st, cd, CNT.get('pack',0), CNT.get('exec',0)))
    if st == 0xB: break

print()
print(' k  state countdown pack exec')
for k, st, cd, p, e in seq:
    print(' %2d    %2d     %4d      %d    %d' % (k, st, cd, p, e))
print()
print('+0x3C 写入记录 %d 条:' % len(wc))
for pc_, v in wc[:12]:
    print('  @0x%08X <- %d' % (pc_, v))
