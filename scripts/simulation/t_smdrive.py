"""A-1 闭环: 逐 tick 驱动电机命令状态机 0x0804959A, 记录完整状态迁移表

关键修正 (相对 t_seq2.py):
  * 状态机自己会调递减器 (0x0804959A 内多处 bl 0x802E5B0 -> bx lr? 不, 递减器在
    电机任务 0x08049444 里; 这里先只驱动状态机, 把倒计时交给每 tick 递减一次)
  * 不再手工写 [0x200084D0]; 状态机不自清设备指针
  * 执行器自旋 (0x08049782) 每 tick 抛一次 UC_ERR 才停得下来, 因此单步走

输出: k(第几拍) state cd3C cd40 cd44 cd48 pack 趟计数
"""
import struct
import sys
import lens_sim as L
from unicorn import *
from unicorn.arm_const import *

FW = sys.argv[1] if len(sys.argv) > 1 else 'fw_F051_ver03.bin'
MAXK = int(sys.argv[2]) if len(sys.argv) > 2 else 400
# 闸门 B: 趟间节流 = [+0x10], 由上层命令下发。缺省 10 (逆向得到的实测值)
THROTTLE = int(sys.argv[3]) if len(sys.argv) > 3 else 10

sim = L.LensSim(FW, verbose=False, inject_iris=False)
uc = sim.uc
ST = 0x20007874
CNT = {}


def hk(a, nm):
    def cb(u, addr, size, user):
        CNT[nm] = CNT.get(nm, 0) + 1
    uc.hook_add(UC_HOOK_CODE, cb, begin=a, end=a)


for a, nm in [(0x08037E48, 'pack'), (0x0804970A, 'exec'), (0x0804959A, 'sm'),
              (0x08049444, 'task'), (0x08049A1A, 'decr')]:
    hk(a, nm)

STEPS = {0x080495D8: 's0->1', 0x080495DE: 'case1', 0x08049614: 'case4',
         0x08049624: 'case5', 0x08049636: 'case6', 0x0804964E: 'case7',
         0x0804965E: 'case8', 0x08049686: 'case9', 0x080496F2: 'case10',
         0x08049702: 'case11', 0x08049600: 'exec-fail', 0x0804960E: 'exec-ok'}


def trace(a, nm):
    def cb(u, addr, size, user):
        CNT[nm] = CNT.get(nm, 0) + 1
    uc.hook_add(UC_HOOK_CODE, cb, begin=a, end=a)


for a, nm in STEPS.items():
    trace(a, nm)

uc.reg_write(UC_ARM_REG_MSP, struct.unpack('<I', sim.fw[0:4])[0])
uc.reg_write(UC_ARM_REG_PC, 0x08003450)
uc.reg_write(UC_ARM_REG_XPSR, 0)


def rd(a):
    try:
        return struct.unpack('<I', uc.mem_read(a, 4))[0]
    except Exception:
        return -1


def step(n=2000):
    pc = uc.reg_read(UC_ARM_REG_PC)
    try:
        uc.emu_start(pc | 1, 0, 0, n)
    except UcError as e:
        if e.errno not in (UC_ERR_READ_UNMAPPED, UC_ERR_WRITE_UNMAPPED, UC_ERR_FETCH_UNMAPPED):
            return False
    sim.cycles += n
    sim._refresh_devices()
    return True


def to_safe(lim=2000):
    """精确停在主循环的 0x0802E41C (= `ldr r0,[pc,#0x104]`)。

    坑: 0x0802E40E~0x0802E414 会 `ldr r0,[r5]; ldr r0,[r0,#4]; blx r0`,
    直接解引用链表游标 [0x20008450]。emu 分块一旦断在这几条之间,
    PC 就停在 0x0802E410/0x0802E412, 此时游标可能已被固件推到 0,
    再继续就 NULL 解引用。所以只用一条判据: PC == 0x0802E41C。
    """
    for i in range(lim):
        if uc.reg_read(UC_ARM_REG_PC) == 0x0802E41C:
            return 0x0802E41C
        if not step(300):
            break
        sim._refresh_devices()
    return uc.reg_read(UC_ARM_REG_PC)


def call_fn(t, ret):
    uc.reg_write(UC_ARM_REG_LR, ret | 1)
    uc.reg_write(UC_ARM_REG_PC, t | 1)


def tick():
    """一拍: 倒计时全部减 1 + 全局时基 [0x200084F8] 走 1ms"""
    sim.vtick += 1
    try:
        uc.mem_write(L.TICK_VAR, struct.pack('<I', sim.vtick))      # 0x200084F8
        uc.mem_write(0x200084FC, struct.pack('<I', sim.vtick))      # 0x200084FC 同源
    except Exception:
        pass
    for off in (0x3C, 0x40, 0x44, 0x48):
        v = struct.unpack('<i', uc.mem_read(ST + off, 4))[0]
        if v:
            uc.mem_write(ST + off, struct.pack('<i', v - 1))


def push_executor_out():
    """执行器尾部自旋 0x08049782/0x0804978A/0x0804979E:
    真机上靠 (a) 驱动 IC 清 [0x200082D0+7] (b) 0x0803A62A()==0 (恒0) (c) 3ms 时基
    仿真里三项条件都满足, 但 emu_start 的指令配额可能在循环中途断掉 -> 手工推到出口"""
    for _ in range(6):
        p = uc.reg_read(UC_ARM_REG_PC)
        if p in (0x08049782, 0x08049784, 0x08049786, 0x08049788):
            uc.mem_write(0x200082D0 + 7, bytes([0]))
            uc.reg_write(UC_ARM_REG_PC, 0x0804978A | 1)
            step(500)
        elif p in (0x0804978A, 0x0804978C, 0x0804978E):
            uc.reg_write(UC_ARM_REG_PC, 0x08049792 | 1)
            step(500)
        elif p in (0x0804979E, 0x080497A2, 0x080497A4, 0x080497A8, 0x080497AC,
                   0x080497B0, 0x080497B4, 0x080497B6, 0x080497BA, 0x080497BE, 0x080497C0):
            # 把"首次进循环的时刻"拨到 3ms 之前 => 循环立即满足退出条件
            uc.mem_write(0x20008360, struct.pack('<I', (sim.vtick - 4) & 0xFFFFFFFF))
            step(500)
        else:
            return


# ---- boot 到主循环 ----
for i in range(2000):
    if not step(500):
        break
    if uc.reg_read(UC_ARM_REG_PC) == 0x0802E41C:
        break
pc = to_safe()
assert pc == 0x0802E41C, 'boot 未进主循环, PC=0x%08X' % pc

# ---- 绑定假设备 ----
FAKE = 0x20001E80
obj = bytearray(0x20)
struct.pack_into('<H', obj, 0x04, 0x1000)
struct.pack_into('<H', obj, 0x06, 0x1000)
struct.pack_into('<H', obj, 0x0E, 7)
uc.mem_write(FAKE, bytes(obj))
uc.mem_write(0x20001DE0, struct.pack('<I', 1))
uc.reg_write(UC_ARM_REG_R0, FAKE)
call_fn(0x0803BED6, 0x0802E41C)
for i in range(1200):
    if not step(500):
        break
    if uc.reg_read(UC_ARM_REG_PC) == 0x0802E41C:
        break
# 绑定后可能有一次链表重装填, 游标可能被清空 -> 重装
if rd(0x20008450) in (0, 0xFFFFFFFF):
    uc.mem_write(0x20006F30, struct.pack('<I', 0x0804E32C))
    uc.mem_write(0x20008450, struct.pack('<I', 0x20006F30))
pc = to_safe()
assert pc == 0x0802E41C, '设备绑定后未回到安全点, PC=0x%08X' % pc

# ---- 起点: 状态 1 (等同收到"移动"请求) ----
uc.mem_write(ST + 0x50, bytes([1]))
uc.mem_write(ST + 0x14, struct.pack('<I', 0))     # 位置无效 => 目标 0xFFFF
uc.mem_write(ST + 0x18, struct.pack('<I', 0))
uc.mem_write(ST + 0x10, struct.pack('<I', THROTTLE))   # [+0x10] => 趟间节流 tick
uc.mem_write(ST + 0x64, struct.pack('<I', 0))     # 无斜率修正
uc.mem_write(ST + 0x60, struct.pack('<I', 0))

rows = []
for k in range(MAXK):
    pc = uc.reg_read(UC_ARM_REG_PC)
    if pc != 0x0802E41C:
        rows.append((k, 'LOST', pc, 0, 0, 0, 0, CNT.get('pack', 0), rd(ST + 0x28)))
        break
    # 每拍: 调一次状态机, 然后让主循环自己跑完整一轮回到安全点
    call_fn(0x0804959A, 0x0802E41C)
    ok = False
    for _ in range(400):
        if not step(500):
            break
        push_executor_out()
        if uc.reg_read(UC_ARM_REG_PC) == 0x0802E41C:
            ok = True
            break
    st = uc.mem_read(ST + 0x50, 1)[0]
    c3c = struct.unpack('<i', uc.mem_read(ST + 0x3C, 4))[0]
    c40 = struct.unpack('<i', uc.mem_read(ST + 0x40, 4))[0]
    c44 = rd(ST + 0x44)
    c48 = rd(ST + 0x48)
    rows.append((k, 'ok' if ok else 'LOST', st, c3c, c40, c44, c48,
                 CNT.get('pack', 0), rd(ST + 0x28)))
    tick()
    if not ok or st == 0xB:
        break

print()
print('固件: %s' % FW)
print(' k  state  cd3C  cd40  cd44  cd48  pack 趟#')
for r in rows:
    if r[1] == 'LOST':
        print(' %3d  LOST @0x%08X' % (r[0], r[2]))
        continue
    print(' %3d   %2d    %4d  %4d  %4d  %4d   %d   %d'
          % (r[0], r[2], r[3], r[4], r[5], r[6], r[7], r[8]))
print()
print('调用计数: ' + '  '.join('%s=%d' % (k, v) for k, v in sorted(CNT.items())))

# 机器可读汇总行 (供 t_gate.py 之类的批量实验解析)
last = rows[-1] if rows else (0, 'LOST', 0, 0, 0, 0, 0, 0, 0)
seq = []
for r in rows:
    if r[1] == 'ok' and (not seq or seq[-1] != r[2]):
        seq.append(r[2])
print('RESULT total=%d final_state=%d pack=%d seq=%s'
      % (len(rows), last[2] if last[1] == 'ok' else -1,
         CNT.get('pack', 0), ','.join(str(s) for s in seq)))
