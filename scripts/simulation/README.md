# 仿真工具说明

Unicorn 板级仿真器 + 静态分析工具链。用于无硬件条件下验证固件逻辑、测量时序、做判别实验。

## 环境

- Python 3.13+
- `unicorn==2.1.4`、`capstone>=5.0`
- 固件镜像通过环境变量 `FW_IMAGE` 或命令行参数提供（**仓库里没有固件**）

```bash
export FW_IMAGE=/path/to/your/firmware.bin
```

## 核心工具

| 脚本 | 用途 |
|---|---|
| `lens_sim.py` | 板级仿真器主体（boot / 时间轴 / 设备模型） |
| `t_timeline.py` | 真实时间轴验证（V1–V8 + H0 拍长） |
| `t_enc.py` | 真实运动闭环（编码器反馈 + 固件自跑斜坡） |
| `t_abc.py` | 六固件 A/B/C 量化对比（提速比权威出数工具） |
| `t_enc.py` 参数 | `<固件> <max_tick> <目标> <K>`，**K 必须传**（默认 0 是开环，会卡在 5/8） |
| `t_window_probe.py` | 快速窗口逐拍采样探针 |
| `t_de0_ab.py` | DE0=1 vs 2 判别实验 |
| `t_frametype_ab.py` | 帧类型 4 vs 5 判别实验 |
| `t_initchain_probe.py` | boot 期 init 链动态打点 |
| `t_static_ref_probe.py`（`fw_static_ref_probe.py`） | 可靠引用反查（修了老工具 regstate 假阳性 bug） |

## 仿真驱动八条铁律

1. 安全点必须 `0x0802E41C`；`0x0802E41A` 是 `str r0,[r5]` 会毁链表游标。
2. 不能用 `0x0802E40E..0x0802E43A` 区间判安全（含 ldr/blx 会 NULL 解引用）。
3. boot 至少 261 个 500 指令块才进主循环。
4. 时钟切换必须仿真（`RCC_CFGR` 第 8 次读时切到 PLL）。
5. 异步引擎 `0x50000408` 的 bit31 必须清零。
6. `_dev_commit` 参数不能叫 `a`（与局部变量撞名）。
7. **tick 由 Python 独占写，不跑 SysTick ISR 主体**（无机身应答模型时 ISR 破坏 r4 越界）；boot 完成 rebase `next_tick`。
8. **chunk 边界交付 + 对齐**：`n=min(chunk,max(1,next_tick-cycles))`，否则漏计 cycles。

## 工具陷阱

- `t_writers.py` / `wsearch.py` 有假阴性（寄存器覆盖不清 regstate / 窗口太短）。历史多条"零写点"结论因此作废。用 `fw_static_ref_probe.py` 的"最近定义寄存器"回溯重判。
- `t_abc.py` 结束会 `rmtree` 临时目录，并行脚本请用独立 `_vNN_tmp`。
- 提速比只能由 `t_enc`/`t_abc` 的忠实闭环出；`t_unlock_drive` 的强制 PHASE=6 循环**非忠实墙钟**（靠电机模型推状态机），仅作上层序列/模式位探针。
