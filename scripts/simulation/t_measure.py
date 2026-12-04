"""单步精确测量趟间等待消耗的 tick 数"""
import struct
import lens_sim as L
from unicorn import *
from unicorn.arm_const import *

def measure(fw, label):
    sim = L.LensSim(fw, verbose=False, inject_iris=False)
    uc = sim.uc
    packs = {'n': 0}
    uc.hook_add(UC_HOOK_CODE, lambda u,a,s,us: packs.__setitem__('n', packs['n']+1),
                begin=0x08037E48, end=0x08037E49)
    uc.reg_write(UC_ARM_REG_MSP, struct.unpack('<I', sim.fw[0:4])[0])
    uc.reg_write(UC_ARM_REG_PC, 0x08003450)
    uc.reg_write(UC_ARM_REG_XPSR, 0)
    def step(n=2000):
        pc=uc.reg_read(UC_ARM_REG_PC)
        try: uc.emu_start(pc|1,0,0,n)
        except UcError as e:
            if e.errno not in (UC_ERR_READ_UNMAPPED,UC_ERR_WRITE_UNMAPPED,UC_ERR_FETCH_UNMAPPED): return False
        sim.cycles+=n; sim._refresh_devices(); sim._motor_progress(); return True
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
    uc.mem_write(0x20007874+0x50, bytes([1]))
    pc=to_safe()
    call_fn(0x0804959A, pc)

    # 单步: 每次到达 cmp 指令 (0x080497C4) 记录 r7 并推进 tick
    hits = 0
    seen = []
    for i in range(30000):
        p = uc.reg_read(UC_ARM_REG_PC)
        if p == 0x080497C4:
            hits += 1
            r7 = uc.reg_read(UC_ARM_REG_R7)
            seen.append(r7)
            sim.vtick += 1
            uc.mem_write(L.TICK_VAR, struct.pack('<I', sim.vtick))
        try: uc.emu_start(p|1, 0, 0, 1)
        except UcError: pass
        sim._motor_progress()
        if packs['n'] > 0 and p not in (0x080497C4,) and hits > 0 and i > 500:
            if p < 0x08049700 or p > 0x080497D0:
                break
    print('%-10s: pack=%d  等待点命中=%d  r7 序列=%s' % (label, packs['n'], hits, seen[:8]))
    return hits

a = measure('fw_F051_ver03.bin', '原版 v3')
b = measure('更新固件_光圈提速_v2/F051_24_Ver04_iris_fast_v2.bin', '补丁版 v4')
print()
print('原版每趟等 %d tick, 补丁版每趟等 %d tick' % (a, b))
if b: print('趟间等待缩短 %.1fx' % (a/b))
