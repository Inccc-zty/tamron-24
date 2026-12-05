# gate-hunter 答案卡：位置通道写入 gate / 传感器使能 / DMA 窗口判别（2026-12-05）

> 执行：general-purpose-4（gate-hunter）。固件 `fw_F051_ver03.bin`；新文件全部 `gt_` 前缀；未改老脚本、未碰硬件/ETZ21/固件写入。
> 判据：字段溯源 + 运动学后果；只限定 Ver.03 + 当前建模输入，不写「100% 不在固件内」。

## 0. 给裁判的结论

**找到一个真实软件 gate：`0x20008579` 是 IRIS_TICK 的传感器采样/插值使能位。但它不是「允许外部写位置通道」的写入闸门；没有观察到它在 1~4s 窗口内发生 1→0 切换，也没有观察到 DMA 在窗口关闭时被关掉。当前证据不支持用它解释「快速窗口关闭后永久变慢」。**

三条硬证据：

1. **0x20008579 只 gate 采样链，不 gate 位置通道写入。** `0x080334B0`（IRIS_TICK）先 `ldrsb [0x20008579]`（`gt_ref_8579.log:3`），非 0 才执行 `0x08035E80`（采样 0x20007C30+2/+4 → POS+0x18/+0x1C → 插值 POS+0x84 → POS+0x70）和 `0x08036218`（move_start）。受控实验：gate=1 + S+2=0x0100/S+4=0x0200 → POS84=0x00028000、POS70=0x40028000，且 IRIS_GATE_TAKEN/ENC_MAINTAIN/INTERP/POS84_WR/POS70_WR/IRIS_MOVE_START 各 1 次；gate=0 时全部 0 次、字段不变（`gt_gate_perturb.log:2-9`）。但把 POS84 外部写成 0x00012340 后，`0x08035F78` 在 gate=0 和 gate=1 下都把 POS70 写成 0x40012340（`gt_gate_perturb.log:10-13`）。所以 gate 管的是「固件是否去采样」，不是「外部能否写 POS84」。
2. **TIM3_CNT 写路径完全无 gate。** `0x080331E0` 是 boot 初始化序列内的清零（`gt_dis_331b0_3210.log:20`）；`0x080331FE` 是 4 行裸包装：`str [0x40000400+0x24] = r0`（`gt_dis_331b0_3210.log:32-37`），静态唯一直接调用者 `0x0803A6F2`（case7/mode1 home 链路，`gt_call_331fe.log:2`），条件是 mode/home 而非时间/传感器。动态直接调用 `0x080331FE(800)` 即刻把 CNT 写成 0x320（`gt_gate_perturb.log:16-17`），中间无任何使能检查。全固件无 `0x40000424` 字面量（`gt_imm_cnt.log`），未见 DMA 目标指向 CNT。
3. **窗口期没有 gate 时间切换，也没有 DMA 关窗。** native boot 后 `0x20008579=0`、`0x20008577(PHASE)=4`，4000 tick 逐拍不变；直接把 0x20008579 置 1 后它保持 1 到 4000 tick，未触发 IRIS_TICK，位置/PWM/tgt/CNT 全不变（`gt_gate_native.log:2,22-33`、`gt_gate_force_bit.log:22-34`、`gt_flags_trace.log:1-17`）。DMA 侧 boot 把 DMA2 Ch5 配成循环传输：CCR 写 0x2580 → 0x25A3（EN=1，PC `0x0802F09A`）、CNDTR=4、CPAR=`0x50000000`、CMAR=`0x20007C52`（`gt_gate_native.log:13-21`、`gt_dma_ccr_dis.log:1-18`）；4000 tick 内 DMA/外设写 0 次，CCR 恒 0x25A3（`gt_flags_trace.log:17`、`gt_gate_native.log:114`）。没有 3~4s 关闭点。

## 1. 0x20008579 完整静态账本

- 全固件精确 ref = 5：读 1（`0x080334B6`）、写 4（`0x08033746`/`0x08033770`/`0x08033806`/`0x0803382C`），见 `gt_ref_8579.log`。
- 置 1 只有 `0x08033776`：前置 `0x0802E046(0,2,0,0)==2`，随后 iris_start/init，最后写 PHASE=6、0x20008578=0、0x20008579=1（`gt_fn_33776.log:54-104`）。
- 清 0 有三处：`0x080336E0`（PHASE=4）、`0x0803374C`（PHASE=0）、`0x0803380C`（入参 0/1 时清 gate、PHASE=4）（`gt_fn_336e0.log:81-107`、`gt_fn_3374c.log:38-53`、`gt_fn_3380c.log:105-121`）。
- 静态直接调用者为 0；但 boot 后 RAM 0x20001B78 存在 Thumb 指针 `0x08033777`（同表还有 gate off / 0x08033A8F），说明可经运行期 vtable 间接进入（`gt_ram_ptr.log:1-14`）。本 harness 4000 tick 未命中这些入口，真机是否由握手/硬件触发 = unknown。
- 同类邻域字段 `0x20008577..0x2000857F/0x20008588`、LENS+0x36/0x37 逐拍值全恒定，未见窗口开关（`gt_flags_trace.log:5-16`）。

## 2. 传感器链与 DMA 的关系

- 采样入口：`0x080334B0` 把 0x20007C30+2/+4 送 `0x08035E80` → POS+0x18/+0x1C；`0x0803E676` 插值到 POS+0x30/+0x34；`0x0803E6F4` 写 POS+0x84；`0x0803E730` 写 POS+0x70（`gt_sensor_src.log:23-56`、`gt_seed_35f78.log`）。
- 缓冲区地址 0x20007C30 的静态引用仅 `0x08033C40`（IRIS_TICK 传入）和 `0x080307A0`（getter）；0x20007C52 由 `0x08030708` 用作另一指针（`gt_ref_7c30.log`、`gt_7c52_loaders.log`）。
- boot DMA 配置把异步区 0x50000000 循环搬到 0x20007C52，CNDTR=4、16-bit、固定内存地址（`gt_gate_native.log:13-21`）。这是硬件输入通道，但其目标和 0x08035E80 读的 +2/+4 不是同一字段；是否经过硬件映射到采样值 = unknown。

## 3. 运动学判别（不拿 tick 当速度）

- gate=1 时位置字段确实被传感器值推动（POS84 0→0x28000，POS70→0x40028000）并调用 move_start；gate=0 时芯片不动。这是「采样开/关」，不是「目标一次到位」。
- 当前 native 与强制 gate 轨迹里 `APER+0x20(tgt)`、`pos`、`PWM`、`CNT` 均无快慢切换；没有出现「窗口内 tgt 一步到位、窗口后逐档小步」的动力学差异。因此不能升级为 A5/E1 位点。
- 外部直写 POS84 绕过 gate 进入 POS70 的事实，与全队此前「第二 MCU/DMA 直写 CNT/POS+0x84」unknown 一致：若真机存在该硬件写者，软件 gate 也拦不住它。

## 4. 边界与 unknown

- 本结论限定 Ver.03 + 当前 Unicorn harness（native boot、4000 tick、未建模真实握手/第二 MCU 时序）。不写「100% 不在固件内」。
- 未建模：真机 0x20008579 vtable 触发条件、DMA 在真实调度推进后是否被其他路径关闭、0x50000000/0x50000440 异步区真实数据源、第二 MCU 是否直写 CNT/POS+0x84。这些需 SWD/真机采集。
- 可确认的负面事实只是：**在已跑轨迹里没有 gate 的 1→0 时间切换，也没有 DMA 关窗；0x20008579 不是位置通道写入使能。**

## 5. 复现与交付

新文件：`gt_ref_8579.log`、`gt_call_331e0.log`、`gt_call_331fe.log`、`gt_call_331f4.log`、`gt_call_2f3b8.log`、`gt_call_334b0.log`、`gt_call_3e6dc.log`、`gt_dis_331b0_3210.log`、`gt_dis_2f3a0_400.log`、`gt_fn_336e0.log`、`gt_fn_3374c.log`、`gt_fn_33776.log`、`gt_fn_3380c.log`、`gt_flags_857x.log`、`gt_litmap_periph.py/.log`、`gt_dma_bases.log`、`gt_dma_dis.log`、`gt_dma_fn.log`、`gt_dma_ccr_dis.log`、`gt_dma_callers.log`、`gt_dma_deinit_callers.log`、`gt_dma_deinit_fns.log`、`gt_sensor_src.log`、`gt_ref_7c30.log`、`gt_7c30_caller.log`、`gt_7c52_loaders.log`、`gt_fn_306f6.log`、`gt_imm_cnt.log`、`gt_imm_7c52.log`、`gt_ram_ptr.py/.log`、`gt_gate_trace.py`、`gt_gate_native.log`、`gt_gate_force_on.log`、`gt_gate_force_bit.log`、`gt_gate_perturb.py/.log`、`gt_flags_trace.py/.log`、本卡。

```bash
cd PROJECT_ROOT/提速固件开发_v2/03_仿真环境
export PYTHONPATH=PROJECT_ROOT/tools/_pydeps
python fw_static_ref_probe.py ref 0x20008579 0
python gt_gate_trace.py > gt_gate_native.log 2>&1
GT_FORCE=bit python gt_gate_trace.py > gt_gate_force_bit.log 2>&1
python gt_gate_perturb.py > gt_gate_perturb.log 2>&1
python gt_flags_trace.py > gt_flags_trace.log 2>&1
python gt_ram_ptr.py > gt_ram_ptr.log 2>&1
```
