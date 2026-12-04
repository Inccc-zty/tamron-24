# -*- coding: utf-8 -*-
"""Prepend a deprecation banner to the obsolete report."""
import io

P = r'PROJECT_ROOT/完整资料汇总\光圈提速_逆向结论_v22.md'

HDR = """> # 本文档已作废（2026-09-29 22:33）
>
> 本文第 1~11 节的结论在后续实测中被大量推翻，包括：
> `[0x20006DD4+0x154] -> TIM1 CCR` 通路、`0x0803A53C` 循环冗余、
> `[0x20007A14+0x00]` 是步距、`[0x20008314]` 是主状态机 等。
>
> **唯一仍然有效的内容**：v24 实测确认 `0x0803A678` 是【对焦】速度开关
> （`[0x20006DD4+0x10]==1` 走 v/6 封顶 5 = 慢；否则封顶 35 = 快）。
>
> **请改用 `腾龙F051光圈提速_完整逆向报告.md`**，其中包含：
> 9 次刷机实验全记录、已证伪方向清单（不要再碰）、开源自检的完整结构、
> 光圈标定表全字段 dump、完整调用链还原、工具与环境备忘。
>
> ---

"""

s = io.open(P, encoding='utf-8').read()
if s.startswith('> # 本文档已作废'):
    print('已有作废声明，跳过')
else:
    io.open(P, 'w', encoding='utf-8').write(HDR + s)
    print('已在旧文档头部插入作废声明 (%d 字节)' % (len(HDR) + len(s)))
