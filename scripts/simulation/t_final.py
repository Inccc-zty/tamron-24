"""调用电机命令状态机 0x0804959A (状态1) -> 执行器 -> pack_fn"""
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
for a,nm in [(0x08037E48,'pack_fn'),(0x0804970A,'executor'),(0x0804959A,'cmd_sm'),
             (0x08034F78,'pipeline'),(0x08037EA0,'move_exec')]:
    hk(a,nm)
uc.reg_write(UC_ARM_REG_MSP, struct.unpack('<I', sim.fw[0:4])[0])
uc.reg_write(UC_ARM_REG_PC, 0x08003450)
uc.reg_write(UC_ARM_REG_XPSR, 0)
SAFE=0x0802E43A
ST=0x20007874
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
print('主循环 cycles=%d' % sim.cycles)
# 设备绑定
FAKE=0x20001E80
obj=bytearray(0x20)
struct.pack_into('<H',obj,0x04,0x1000); struct.pack_into('<H',obj,0x06,0x1000)
struct.pack_into('<H',obj,0x0E,7)
uc.mem_write(FAKE,bytes(obj)); uc.mem_write(0x20001DE0, struct.pack('<I',1))
uc.reg_write(UC_ARM_REG_R0, FAKE)
call_fn(0x0803BED6, SAFE); step(15000)

print('电机状态 [0x20007874+0x50] = %d' % uc.mem_read(ST+0x50,1)[0])
print('[0x20007874+0x14] = %d (0 => 下发 0xFFFF homing)' % rd(ST+0x14))
uc.mem_write(ST+0x50, bytes([1]))     # 置状态1 => 执行器
print('置状态1, 调用 cmd_sm 序列...')

for k in range(12):
    pc=to_safe()
    if not (0x0802E40E<=pc<=0x0802E43A):
        print('离开主循环 PC=0x%08X' % pc); break
    call_fn(0x0804959A, pc)
    # 让执行器的自旋握手通过
    uc.mem_write(0x200082D0+7, bytes([0]))
    step(3000)
    print('  k=%d 状态=%d pack=%d exec=%d' % (k, uc.mem_read(ST+0x50,1)[0],
          CNT.get('pack_fn',0), CNT.get('executor',0)))
    if CNT.get('pack_fn',0) >= 2: break

print()
for nm in ['pipeline','move_exec','cmd_sm','executor','pack_fn']:
    print('  %-10s : %d' % (nm, CNT.get(nm,0)))
print('PC=0x%08X' % uc.reg_read(UC_ARM_REG_PC))
if sim.moves:
    print('pack 记录:', sim.moves[:4])
