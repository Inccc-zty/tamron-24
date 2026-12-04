import io

src = io.open(r'构建脚本\build_v24.py', encoding='utf-8').read()

src = src.replace(
    'v24 —— 腾龙 F051 (24mm F/2.8 Di III VXD G2) 光圈提速',
    'v23 —— 腾龙 F051 (24mm F/2.8 Di III VXD G2) 光圈提速（激进版）')

old_block = (
    '=== v23 与 v24 的关系 ===\n'
    '  v23 = 循环只跑一次 + 空转 20->4\n'
    '  v24 = 循环只跑一次 + 空转直接归零   ← 本文件，v23 的超集\n')
new_block = (
    '本版 = 循环只跑一次 + 节流空转直接归零（激进版）\n')
assert old_block in src, 'block1 anchor missing'
src = src.replace(old_block, new_block)

src = src.replace('VMJ = 24                 # 0x18 -> 机身显示 18',
                  'VMJ = 23                 # 0x17 -> 机身显示 17')
src = src.replace('版本号 VMJ=24 = 0x18，机身会显示 18（按十六进制读，与 v22 显示 16 同理）。',
                  '版本号 VMJ=23 = 0x17，机身会显示 17（按十六进制读，与 v22 显示 16 同理）。\n'
                  '注意：镜头写入后需要更高版本号才能再次写入，本版必须比已装的 22 高。')
src = src.replace('成品_v24', '成品_v23')
src = src.replace('v24_patched.bin', 'v23_patched.bin')
src = src.replace('v23/v24 改为消除固件自身在', 'v23 改为消除固件自身在')
src = src.replace('   v24 不再改它。', '   本版不再改它。')

io.open(r'构建脚本\build_v23.py', 'w', encoding='utf-8').write(src)

chk = io.open(r'构建脚本\build_v23.py', encoding='utf-8').read()
for need in ('VMJ = 23', 'THROTTLE = 0x00', "成品_v23", '机身会显示 17', '激进版'):
    assert need in chk, f'missing: {need}'
assert 'v24' not in chk.replace('v24_patched', ''), 'residual v24'
print('build_v23.py 已生成并自检通过: VMJ=23, THROTTLE=0x00, OUTDIR=成品_v23')
