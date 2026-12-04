"""
跨腾龙镜头固件对比 —— 用"不同镜头的关系"反推光圈马达的真实控制量。

假设：光圈马达硬件与驱动代码在各腾龙镜头间是同一套（同一 codebase 派生），
      差异只出现在标定数据里。
若成立，则：
  - 光圈相关函数地址应在 8 个镜头中完全对齐
  - 光圈速度相关"数据"在不同镜头间应当不同，且能看出谁是异常值

方法：把 8 个 BIN 与 F051 逐字节比对，输出：
  1. 每个镜头的整体差异率
  2. F051 里已确认的光圈/电机相关代码段，在其他镜头中是"完全相同"还是"不同"
     - 完全相同 -> 共享代码（说明这段是通用逻辑）
     - 不同     -> 这一段里含该镜头特有的标定值（这就是我们要找的旋钮）
"""
import os, hashlib

BASE = r'PROJECT_ROOT/完整资料汇总'
F051 = 'F051_24mm_固件明文镜像_STM32.bin'

LENSES = {
    'F051_24mm':  F051,                      # 目标 24mm f/2.8
    'F050_20mm':  'F050_20mm_STM32.bin',     # 20mm 定焦
    'F053_35mm':  'F053_35mm_STM32.bin',     # 35mm f/1.8
    'A036_28-75': 'A036_2875_RXD_STM32.bin', # 28-75 f/2.8-4
    'A046_17-28': 'A046_1728_RXD_STM32.bin', # 17-28 f/2.8
    'A047_70-300':'A047_70300_RXD_STM32.bin',# 70-300 f/2.8-4.5
    'A056_16-180':'A056_70180_VXD_STM32.bin',# 16-180 f/2.8 VXD
    'A071_28-200':'A071_28200_RXD_STM32.bin',# 28-200 f/2.8-5.6
}

data = {}
for k, fn in LENSES.items():
    p = os.path.join(BASE, fn)
    if not os.path.exists(p):
        print('MISSING', fn); continue
    data[k] = open(p, 'rb').read()
    print(f'{k:12s} {len(data[k]):7d} B  sha1={hashlib.sha1(data[k]).hexdigest()[:12]}')

ref = data['F051_24mm']
N = min(len(ref), min(len(v) for v in data.values()))
print(f'\n统一比对长度: {N} (0x{N:X})\n')

# F051 中已确认的光圈/电机相关区段
REGIONS = [
    ('0x2DF5C 设备方法vtable派发',   0x2DF5C, 0x2E0A0),
    ('0x33320 TIM1 CCR1/CCR2 写入',  0x33320, 0x33360),
    ('0x36300 电机任务(主)',         0x36300, 0x36700),
    ('0x39B00 状态初始化(+0x154=500)',0x39B00, 0x39E00),
    ('0x3A310 电机状态/轮询',         0x3A310, 0x3A3C0),
    ('0x3A442 节流延时函数',          0x3A442, 0x3A4DE),
    ('0x3A4DE 光圈单步(±512)',       0x3A4DE, 0x3A53C),
    ('0x3A53C 光圈档位分派',         0x3A53C, 0x3A630),
    ('0x3A72C ~ 0x3A844 状态/命令',  0x3A72C, 0x3A880),
    ('0x3A8B6 速度设置(+0x48 超时)', 0x3A8B6, 0x3A8D8),
    ('0x3AB00 快速光圈移动',         0x3AB00, 0x3AC00),
    ('0x3B600 开机自检/关机路径',     0x3B600, 0x3B7C0),
    ('0x36F48 快速模式开关',          0x36F48, 0x36F60),
    ('0x4A252 光圈驱动控制',         0x4A252, 0x4A400),
    ('0x4A466 光圈归位扫描',         0x4A466, 0x4A530),
    ('0x4AB88 光圈归位扫描2',        0x4AB88, 0x4ACA0),
    ('0x33A8E E-mount 指令分派',      0x33A8E, 0x33C40),
    ('0x33220 TIM1 初始化',          0x33220, 0x332D4),
]

print('=' * 100)
print('各区段在各镜头中与 F051 的差异字节数（0 = 完全相同的共享代码）')
print('=' * 100)
hdr = f'{"区段":34s}' + ''.join(f'{k.split("_")[0]:>8s}' for k in LENSES)
print(hdr)
print('-' * 100)
region_diff = {}
for name, s, e in REGIONS:
    row = f'{name:34s}'
    region_diff[name] = {}
    for k in LENSES:
        v = data[k]
        d = sum(1 for i in range(s, e) if ref[i] != v[i])
        region_diff[name][k] = d
        row += f'{d:>8d}'
    print(row)

print()
print('=' * 100)
print('整体差异率')
print('=' * 100)
for k in LENSES:
    v = data[k]
    if k == 'F051_24mm': continue
    d = sum(1 for i in range(0, N) if ref[i] != v[i])
    print(f'  {k:12s} {d:7d} / {N} 字节  ({100*d/N:5.2f}%)')

print()
print('=' * 100)
print('★ 只在少数镜头里不同的字节（= 标定值候选）—— 逐个列出')
print('=' * 100)
others = [k for k in LENSES if k != 'F051_24mm']
# 找出与 F051 不同、但在所有其他镜头中都相同的字节
cand = []
for i in range(N):
    rv = ref[i]
    vals = [data[k][i] for k in others]
    if any(x != rv for x in vals) and len(set(vals)) == 1:
        cand.append((i, rv, vals[0]))
print(f'共 {len(cand)} 个"该镜头独有"的字节')
in_iris = [c for c in cand if 0x33000 <= c[0] <= 0x3C000 or 0x4A000 <= c[0] <= 0x4B000]
print(f'其中落在光圈/电机代码段(0x33000-0x3C000, 0x4A000-0x4B000)的有 {len(in_iris)} 个:\n')
for off, a, b in in_iris[:80]:
    print(f'  0x{off:05X} (0x{0x08000000+off:08X})   F051=0x{a:02X}  其他全部=0x{b:02X}')
if len(in_iris) > 80:
    print(f'  ... 还有 {len(in_iris)-80} 个')
