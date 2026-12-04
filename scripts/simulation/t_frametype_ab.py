#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""t_frametype_ab.py — 判别实验：帧类型(0x20007EC0) 4 vs 5 是否复现"开机快"

【背景】用户第一手：开机 0.06 秒全行程、任意档位准、1~4 秒后永久慢。
  静态取证：0x08037EA0 是"命令类型 5"处理器（条件 [0x20007EC0]==5），
  内部走 6 项表 0x0804DD7C 一次到位/大步路径；历史称它是"开机快"候选。
  窗口探针实测：t_enc/t_stack_bench 全程 FRAME=4（普通分档路径）。

【判别】在忠实闭环里把帧类型强制为 5（hook 每次写 0x20007EC0 时改成 5，
  并在 handler 调用后再覆写一次），对比 FRAME=4：
  - 若 tick 大降 / 一次到位 / 路径命中 0x08037EA0 ⇒ 帧类型5 = 开机快路径，补丁方向明确
  - 若完全相同或崩 ⇒ 帧类型5 不是窗口快路径（或闭环模型喂不进去）

【不修改老文件】动态加载 t_enc.py，注入帧类型强制逻辑。

用法: python t_frametype_ab.py [fw.bin] [max_tick] [目标] [K]
"""
import sys

SRC = 't_enc.py'
FT = '0x20007EC0'


def run_one(force_ft, argv):
    src = open(SRC, 'r', encoding='utf-8').read()

    # 在 boot 后、handler 调用后注入：强制帧类型 + 统计 0x08037EA0 命中
    anchor = "call(0x0803BED6, (0x20001E80,))"
    if anchor not in src:
        raise RuntimeError('找不到 handler 调用锚点')
    inject = anchor + """
    # === t_frametype_ab 注入 ===
    uc.mem_write(%s, struct.pack('<B', FT_VAL))
    FT_HIT = [0]
    def _ft_on(u, a, sz, user):
        FT_HIT[0] += 1
    uc.hook_add(UC_HOOK_CODE, _ft_on, begin=0x08037EA0, end=0x08037EA0)
    # 每次写 %s 都强制回 FT_VAL
    def _ft_w(u, access, addr, size, value, user):
        uc.mem_write(%s, struct.pack('<B', FT_VAL))
    uc.hook_add(UC_HOOK_MEM_WRITE, _ft_w, begin=%s, end=%s + 3)
    # === 注入结束 ===
    """ % (FT, FT, FT, FT, FT)
    src = src.replace(anchor, inject, 1)
    src = src.replace('import struct\n', 'import struct\nFT_VAL = %d\n' % force_ft, 1)

    # 在 RESULT 输出后追加帧类型命中数
    tail = "print('RESULT2 pos=%d mp=%d wait=%d b8peak=%d tgt=%d'"
    if tail in src:
        src = src.replace(tail,
            "print('FT_HIT_08037EA0=%d FT_VAL=%d' % (FT_HIT[0], FT_VAL))\n    " + tail, 1)

    old = sys.argv
    sys.argv = argv
    print('\n' + '=' * 70)
    print('### 强制帧类型 = %d' % force_ft)
    print('=' * 70)
    try:
        exec(compile(src, SRC + '<ft_%d>' % force_ft, 'exec'), {'__name__': '__main__', '__file__': SRC})
    except SystemExit:
        pass
    finally:
        sys.argv = old


def main():
    argv = [SRC] + sys.argv[1:]
    if len(argv) < 5:
        argv = [SRC, 'fw_F051_ver03.bin', '400', '350', '0.02']
    for ft in (4, 5):
        run_one(ft, argv)


if __name__ == '__main__':
    main()
