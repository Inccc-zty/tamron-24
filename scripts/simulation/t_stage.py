"""置移动使能标志, 驱动阶段链推进, 目标 pack_fn"""
import lens_sim as L
import struct
from unicorn import *
from unicorn.arm_const import *

sim = L.LensSim('fw_F051_ver03.bin', verbose=False, inject_iris=False)
uc = sim.uc
CNT = {}
def hk(a, nm):
    def cb(u, addr, size, user): CNT[nm] = CNT.get(nm,0)+1
    uc.hook_add(UC_HOOK_CODE, cb, begin=a, end=a)
for a,nm in [(0x08037E48,'pack_fn'),(0x0804970A,'executor'),(0x08034F78,'pipeline'),
             (0x08037EA0,'move_exec'),(0x08037F58,'st0'),(0x08037F9C,'st1'),
             (0x08038048,'st2'),(0x080383F8,'st3'),(0x080384DC,'st4'),(0x08038536,'st5')]:
    hk(a,nm)
uc.reg_write(UC_ARM_REG_MSP, struct.unpack('<I', sim.fw[0:4])[0])
uc.reg_write(UC_ARM_REG_PC, 0x08003450)
uc.reg_write(UC_ARM_REG_XPSR, 0)
SAFE=0x0802E43A
def rd(a):
    try: return struct.unpack('<I', uc.mem_read(a,4))[0]
    except Exception: return -1
def step(n=2000):
    pc=uc.reg_read(UC_ARM_REG_PC)
    try: uc.emu_start(pc|1,0,0,n)
    except UcError as e:
        if e.errno not in (UC_ERR_READ_UNMAPPED,UC_ERR_WRITE_UNMAPPED,UC_ERR_FETCH_UNMAPPED): return False
    sim.cycles+=n; sim._refresh_devices(); return True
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
call_fn(0x0803BED6, SAFE); step(15000)

pkt=0x20007EC0; desc=0x2000801C; SB=0x20007BA4
uc.mem_write(pkt, bytes([5,0,0,0,1,0]) + struct.pack("<h", 1000))
uc.mem_write(desc, struct.pack('<h', 1000) + b'\x00'*14)
# 移动使能标志
uc.mem_write(0x20007D78+1, bytes([1]))
print('sb+4 初始 =', uc.mem_read(SB+4,1)[0])

for k in range(60):
    pc=to_safe()
    if not (0x0802E40E<=pc<=0x0802E43A):
        print('离开主循环 @k=%d PC=0x%08X' % (k, pc)); break
    call_fn(0x08034F78, pc)
    step(2500)
    if k < 6 or CNT.get('pack_fn'):
        print('  k=%d 阶段=%d st0..st5=%s' % (k, uc.mem_read(SB+4,1)[0],
              [CNT.get(x,0) for x in ('st0','st1','st2','st3','st4','st5')]))
    if CNT.get('pack_fn',0) >= 2: break

print()
for nm in ['pipeline','move_exec','st0','st1','st2','st3','st4','st5','executor','pack_fn']:
    print('  %-10s : %d' % (nm, CNT.get(nm,0)))
print('PC=0x%08X' % uc.reg_read(UC_ARM_REG_PC))
