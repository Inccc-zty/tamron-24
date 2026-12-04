"""
ESIL 模拟：实跑 0x0803A53C（光圈档位分派），精确数出"下发帧数"和"节流握手次数"
对比 原版 v03 与 v23 补丁版。

方法：
  - 0x08037E48（命令下发）与 0x0803A442（节流握手）各装一个计数桩，计数后立即返回
    桩只替换"阻塞等待"，不改变调用次数，使模拟可跑完
  - 桩用 PC 相对字面量读 RAM 计数器（字面量落在原函数体内，空间充足）
  - 计数器用 px 读取（pv4 在本版本有 +1 字节偏移问题）
  - r0 = 档位数 r4，从 0x0803A53C 步进到 0x0803A626（循环出口）
"""
import subprocess, struct, os, re

R2 = r'PROJECT_ROOT/tools\radare2\radare2-6.2.2-w64\bin\radare2.exe'
RASM = r'PROJECT_ROOT/tools\radare2\radare2-6.2.2-w64\bin\rasm2.exe'
WORK = r'C:\f051re'
SCRIPT = os.path.join(WORK, '_sim_run.r2')

C_QUEUE = 0x20008F00
C_THROT = 0x20008F04


def asm(ins, addr):
    r = subprocess.run([RASM, '-a', 'arm', '-b', '16', '-s', f'{addr:#x}', ins],
                       capture_output=True, text=True)
    hx = r.stdout.strip()
    if not hx:
        raise RuntimeError(f'rasm2 failed: {ins!r} {r.stderr!r}')
    return bytes.fromhex(hx)


def make_stub(base, counter):
    code = asm('ldr r0, [pc, #24]', base)      # PC=base+4 -> 读 base+28
    code += asm('ldr r1, [r0]', base + 4)
    code += asm('adds r1, 1', base + 6)
    code += asm('str r1, [r0]', base + 8)
    code += asm('bx lr', base + 10)
    while len(code) < 28:
        code += b'\x00\xbf'
    assert len(code) == 28
    return code + struct.pack('<I', counter)


def run(binpath, r4):
    q = make_stub(0x08037E48, C_QUEUE)
    t = make_stub(0x0803A442, C_THROT)
    cmds = [
        'e scr.color=0', 'e scr.interactive=false', 'e io.cache=true', 'e io.va=true',
        'aei', 'aeim',
        'ar sp=0x20007000',
        f'wx {q.hex()} @ 0x08037e48',
        f'wx {t.hex()} @ 0x0803a442',
        f'wx 00000000 @ {C_QUEUE:#x}',
        f'wx 00000000 @ {C_THROT:#x}',
        'wx 0a200100 @ 0x20007a38',     # [0x20007A14+0x24]
        'wx 0c201000 @ 0x20007a3a',     # [+0x26]
        f'ar r0={r4}',
        'ar sp=0x20007000',
        'aepc 0x0803a53c',
        'aesu 0x0803a626',
        f'px 4 @ {C_QUEUE:#x}',
        f'px 4 @ {C_THROT:#x}',
    ]
    open(SCRIPT, 'w', encoding='ascii').write('\n'.join(cmds))
    p = subprocess.run([R2, '-N', '-a', 'arm', '-b', '16', '-m', '0x08000000', '-q',
                        '-i', SCRIPT, binpath],
                       capture_output=True, text=True, timeout=120)
    nums = []
    for ln in p.stdout.splitlines():
        m = re.match(r'^0x[0-9a-f]+\s+((?:[0-9a-f]{2} ?)+)', ln)
        if m:
            hx = m.group(1).replace(' ', '')
            if len(hx) >= 8:
                nums.append(int(hx[:8], 16))
    if len(nums) < 2:
        raise RuntimeError(f'unexpected output: {p.stdout!r} err={p.stderr!r}')
    return nums[0], nums[1]


if __name__ == '__main__':
    BINS = [('原版 v03', r'C:\f051re\f051.bin'),
            ('v23 补丁版', r'C:\f051re\v23_patched.bin')]
    R4S = (0, 1, 2, 3, 4, 6, 8, 12, 16, 20, 24)
    res = {}
    print('ESIL 实跑 0x0803A53C   （r0 = 档位数 r4）')
    print(f'{"":13s}' + ''.join(f'  r4={n:<2d}    ' for n in R4S))
    print('-' * 106)
    for name, b in BINS:
        row = f'{name:13s}'
        for r4 in R4S:
            a, c = run(b, r4)
            res[(name, r4)] = (a, c)
            row += f'{a:>3d}帧/{c:<2d}节流  '
        print(row)

    print()
    print('=' * 78)
    print('v23 消除了多少次冗余握手（模拟实测，非估算）')
    print('=' * 78)
    for r4 in R4S:
        oq, ot = res[('原版 v03', r4)]
        vq, vt = res[('v23 补丁版', r4)]
        ratio = f'{oq/vq:.0f}x' if vq else 'n/a'
        print(f'  r4={r4:2d} 档: 原版 {oq:3d} 帧 / {ot:2d} 次握手  ->  '
              f'v23 {vq:2d} 帧 / {vt:2d} 次握手   减少 {oq-vq:3d} 帧 ({ratio})')
