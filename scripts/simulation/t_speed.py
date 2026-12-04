"""测一趟的趟间等待: 执行器自旋等 tick 前进 N 次. 原版 vs 补丁版"""
import sys, struct
import lens_sim as L
from unicorn import *
from unicorn.arm_const import *

def run_one(fw, label):
    sim = L.LensSim(fw, verbose=False, inject_iris=False)
    uc = sim.uc
    CNT = {}
    def hk(a, nm):
        def cb(u, addr, size, user): CNT[nm] = CNT.get(nm,0)+1
        uc.hook_add(UC_HOOK_CODE, cb, begin=a, end=a)
    for a,nm in [(0x08037E48,'pack_fn'),(0x0804970A,'executor'),(0x0804959A,'cmd_sm')]:
        hk(a,nm)
    # 执行器等待循环点
    LOOP = 0x0804979E
    spins = {'n': 0}
    def h_loop(u, addr, size, user):
        spins['n'] += 1
        # 每圈让 tick 前进 1 (模拟时间流逝)
        sim.vtick += 1
        uc.mem_write(L.TICK_VAR, struct.pack('<I', sim.vtick))
    uc.hook_add(UC_HOOK_CODE, h_loop, begin=LOOP, end=LOOP+2)

    uc.reg_write(UC_ARM_REG_MSP, struct.unpack('<I', sim.fw[0:4])[0])
    uc.reg_write(UC_ARM_REG_PC, 0x08003450)
    uc.reg_write(UC_ARM_REG_XPSR, 0)
    SAFE=0x0802E43A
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
    call_fn(0x0803BED6, SAFE); step(15000)

    uc.mem_write(0x20007874+0x50, bytes([1]))
    pc=to_safe()
    t0 = spins['n']
    call_fn(0x0804959A, pc)
    step(20000)   # 让执行器自旋直到放行
    print('%-12s: pack=%d exec=%d 自旋圈数=%d' % (
        label, CNT.get('pack_fn',0), CNT.get('executor',0), spins['n']-t0))
    return spins['n']-t0

a = run_one('fw_F051_ver03.bin', '原版 v3')
b = run_one('更新固件_光圈提速_v2/F051_24_Ver04_iris_fast_v2.bin', '补丁版 v4')
print()
if a and b:
    print('提速倍数 = %.2fx  (自旋圈数 %d -> %d)' % (a/b, a, b))
