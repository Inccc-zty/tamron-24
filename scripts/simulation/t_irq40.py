"""cmd=5 + 注入 IRQ40 电机状态调度器, 目标: 命中执行器与 pack_fn"""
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
             (0x080376C6,'motor_task'),(0x08037A02,'step_calc'),(0x08037EA0,'move_exec'),
             (0x0804CA96,'sched_irq40'),(0x0804959A,'exec_wrap'),(0x0804CA45,'irq23'),
             (0x0804CA97,'irq40_entry')]:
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

pkt=0x20007EC0; desc=0x2000801C
uc.mem_write(pkt, bytes([5,0,0,0,0,0,0,0]))
uc.mem_write(desc, struct.pack('<h', 1000) + b'\x00'*14)

for k in range(60):
    pc=to_safe()
    if not (0x0802E40E<=pc<=0x0802E43A): break
    if k % 3 == 0:
        call_fn(0x08034F78, pc)          # 流水线
    elif k % 3 == 1:
        sim.inject_exception(16+40)      # IRQ40 电机调度器
    else:
        sim.inject_exception(16+23)      # IRQ23
    step(3000)
    if CNT.get('pack_fn',0) >= 2: break

print()
for nm in ['pipeline','motor_task','move_exec','step_calc','sched_irq40','irq40_entry','irq23','exec_wrap','executor','pack_fn']:
    print('  %-12s : %d' % (nm, CNT.get(nm,0)))
print('PC=0x%08X vtick=%d' % (uc.reg_read(UC_ARM_REG_PC), sim.vtick))
print('cmd_pkt:', ['%02x'%b for b in uc.mem_read(pkt,10)])
