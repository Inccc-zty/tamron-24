# conv-hunter 答案卡：`0x2000744C` 真源、conv 语义与窗口追踪（2026-12-05）

> 执行：general-purpose-1（conv-hunter）。固件 `fw_F051_ver03.bin`；新文件 `cv_` 前缀，未改老脚本、未碰硬件/固件写入。
> 判据：运动学/字段溯源，不用 `tick<151`。结论严格限定 Ver.03 + 当前建模输入；不写"100%不在固件内"。

## 0. 给裁判的结论（先给）

**`0x2000744C` 是 POS 结构体的编码器累加器 `POS+0x70`，不是机身帧目标，也不是可被命令写成"任意档位"的目标域。它是"当前机械位置的传感器读数"，conv 把它转成绝对 1/3 档索引。窗口期没有出现"一次到位的目标"→"逐档小步目标"的切换；E1 不能由这个字段解释。**

三条硬证据：

1. **写入者是传感器/编码器维护链，不是协议链**：静态 ref 精确命中 5 条全为 RD（`cv_ref_744c.log`）；带寄存器基址的扫描找到的全部 **固件内** WR 只有 `0x08035F8C`（`POS+0x70 = POS+0x84 | 0x40000000`）、`0x0803E730`（`POS+0x70 = POS+0x84 | POS+0x80<<18`），以及初始化清零 `0x0802E926 / 0x0803E546`（`cv_xref_enc.log:642,972,1137-1159`, `cv_dis_encwriters.log`）。`POS+0x84` 由 `0x0803E6F4` 从两路传感器插值算出（`0x0803E676`，输入来自 `0x20007C30+2/+4`，经 `0x080334B0→0x08035E80`）。协议 handler 对这些字段 0 次写入。
2. **conv 是绝对位置换算，不是档位命令**：`0x0803A62E: adds r0,r1,#-0x40000000; asrs r0,#9; bx lr`，即 `(x-0x40000000)>>9`（`cv_dis_conv.log`）。512 累加 = 1 个 1/3 档（与蒸馏 E9 `9189/512≈18` 对账）。`0x080362B0→0x080362B6` 把它写进 `APER+0x20`（mode=0 斜坡目标）；`0x08036276/0x0803627C` 把它写进 APER 镜像。**没有窗口/时间分支，也没有"档位→目标"的写入**：mode=1 走 `APER+0x12`（TIM3_CNT），mode=0 走 conv(当前编码器)，二者都取"当前位置"，不是机身命令值。
3. **4000 tick 窗口/帧追踪无系统性差异**：`cv_window_trace.py` 三种前提（native / frame+PHASE / 全人造正对照）各跑满 4000 tick，逐拍记录 `ENC, RAW, conv, APER+0x20, mode, pos, frame`：
   - native（无注入）：全程 `ENC=0, RAW=0, conv=-2097152, APER+0x20=0`，conv 调用 0 次（`cv_trace_native_fast.log` 汇总）；
   - frame(350)+PHASE：tick≈15 出现 4 次 conv，输入恒 `0x40000000`→输出恒 `0`；`0x20001DD2=350` 随帧变，但 `ENC=0x40000000, conv=0, APER+0x20=0`，与帧档位无关，mode 0→1 后保持（`cv_trace_frame_phase_fast.log:CV CONV/CV WINDOW`）；
   - 人造正对照（恢复 t_enc 的 PHASE/目标/bootstrap/喂 ENC）：`ENC=0x4088E000, conv=17512`，`move_start` 输出 `APER+0x20=17512`（`CV MS wr`），仍是"当前位置=目标"，与喂入的档位 350 无关（`cv_trace_art_fast.log`）。
   三种前提里 ENC 都只取 `0 / 0x40000000 / Python 喂的当前位置`，没有出现"窗口内变成档位目标、窗口后变逐档"的切换。

## 1. 字段身份与完整来源链

```
[硬件传感器] 0x20007C30+2/+4
   └─ 0x080334B0(IRIS_TICK, 受 0x20008579 使能) → 0x08035E80
        ├─ POS+0x18/+0x1C = 原始采样
        ├─ 0x0803E676 → POS+0x30/+0x34 = 两路插值
        └─ 0x0803E6DC → POS+0x84 = 插值结果；POS+0x70 = POS+0x84 | POS+0x80<<18
另一路：0x08035F78(POS)（boot 与 0x0803A6D4 窗口态均调用）
        POS+0x80 = 0x1000；POS+0x70 = POS+0x84 | 0x40000000；POS+0x7C/+0x78 为镜像
读侧：
  0x080362B0/0x080362B6  mode=0 → APER+0x20 = conv(POS+0x70)
  0x0803A65C/0x0803A702 mode 初始化/方向判定 → conv(POS+0x70)
  0x080360DA/0x08036276 编码器维护/采样镜像
```
`cv_ram_probe.log`：boot 后 `POS+0x70=0, POS+0x84=0, POS+0x80=0x1000, 0x20008579=0`（本 harness 未使能传感器采样，故 native 轨迹里 ENC 常驻 0；真机传感器是否随机械转动变化 = unknown，需 SWD）。

## 2. conv 的精确语义

`(x-0x40000000)>>9`（算术右移）：
- `x=0` → `-2097152`；`x=0x40000000` → `0`；`x=0x40000000+512*k` → `k`。
- `k` 是 1/3 档索引（蒸馏 E9：满行程 9189 ≈ 18×512）。
- 这是**绝对读数**，不是增量；一次到位/逐档取决于消费者，conv 本身无窗口概念。
- 直接调用者穷尽 4 处：`0x08036278 / 0x080362B2 / 0x0803A65E / 0x0803A704`，全部先读 `POS+0x70`；字面量池函数指针 0（`fw_static_ref_probe.py call 0x0803A62E`）。另一路 `0x080360DE` 用 `POS+0x70 - POS+0x7C` 再 `>>9` 得档位增量，也是位置差，不是命令目标。
- 位置参考系：`POS+0x70` 与 `TIM3_CNT`（mode=1 的 `APER+0x12`）是两套硬件参考；`0x0803A6F2` 会把 `LENS+0x1C` 写回 TIM3 做标定。

## 3. 与 0x20001DD2 的关系（明确否证）

`0x20001DD2` 是机身帧目标（type03/cmd1B handler）。三条 ref 类型检查：
- `conv 0x0803A62E` 直接调用者静态穷尽仅 4 处：`0x08036278/0x080362B2/0x0803A65E/0x0803A704`，全部以 `POS+0x70` 为入参；literal pool 函数指针 0（`cv_callers_conv.log`）。
- 静态：`0x2000744C` 的 5 条 ref 全在 `0x08035FCE/0x08036266/0x08036292/0x0803A638/0x0803A6D4`，无协议 handler。
- 动态：`CV_FRAME=1` 帧注入后 `0x20001DD2=350`，`ENC/conv/APER+0x20` 4000 tick 逐拍不变（`cv_trace_frame_phase_fast.log`）。
- 全扫描：`0x00..0xFF` 单帧写 `0x2000744C` 0 条（继承 `nat_cmdscan_all.log` 同方法，本次未重扫全 cmd，但新增字段的静态 WR 集合已穷尽固件内路径）。

**结论**：`0x2000744C` 不是 `0x20001DD2` 的转换结果。二者在当前建模输入中无连接；若真机存在第二 MCU/DMA 直接写传感器 RAM，本环境无法观测（unknown，不作绝对否定）。

## 4. 窗口期的"系统性差异"到底是什么

唯一与窗口相关的可观测差异是**参考系重 seeding**，不是目标切换：
- `0x08039FC6 → 0x0803A6D4(POS) → 0x08035F78(POS)`：某上层状态（窗口路径之一）把 `POS+0x70` 重算为 `0x40000000 | POS+0x84`。
- 这使 conv 从 `-2097152`（ENC=0）变为 `0`（ENC=0x40000000），`APER+0x20` 随之取 0/当前位；它**没有携带档位数值**。
- `0x080399F4`（开窗 one-shot 调用点 `0x08039E22`）清的是 **APER+0x70..0x7C/+0x84**（`cv_dis_399f4.log:08039ACA-08039ADC`），不是 POS+0x70；窗口/稳态对源字段一视同仁。

因此用户现象 E1（窗口内任意档位快且准）的位点**不在这里**。本字段可作为"当前位置读数"参与慢速闭环，但不能产生任意档位命令。

## 5. 正当的 unknown（不写过头话）

- 真机 `0x20008579`（iris 采样使能）、`0x20007C30+2/+4` 传感器值、第二 MCU/DMA 是否写 POS+0x84：本 harness 未建模，unknown。
- 4000 tick 长追踪已完成（`cv_trace_*_fast.log`）；`CV_FAST=1` 仅把 `t_enc.call()` 的安全指令上限缩 100 倍，已对前 100 拍在三种前提下逐字节 diff=0，不改变字段轨迹。
- native 轨迹里 `ENC=0` 是因为本 harness 的 `0x20008579`（iris 采样使能）和传感器输入均为 0，不是"真机该字段恒 0"。
- 不写"100% 不在固件内"；只写"Ver.03 + 当前建模输入下，`0x2000744C` 是传感器读数，不是 E1 位点"。

## 6. 复现

```bash
cd PROJECT_ROOT/提速固件开发_v2/03_仿真环境
export PYTHONPATH=PROJECT_ROOT/tools/_pydeps
python fw_static_ref_probe.py ref 0x2000744C 4
python cv_xref_enc.py > cv_xref_enc.log
CV_MAXT=4000 CV_FAST=1 python -u cv_window_trace.py > cv_trace_native_fast.log 2>&1
CV_MAXT=4000 CV_FAST=1 CV_FRAME=1 CV_PHASE=1 CV_TGT=350 python -u cv_window_trace.py > cv_trace_frame_phase_fast.log 2>&1
CV_MAXT=4000 CV_FAST=1 CV_ART=1 CV_TGT=350 python -u cv_window_trace.py > cv_trace_art_fast.log 2>&1
```

交付：`cv_ref_744c.log`、`cv_xref_enc.py/.log`、`cv_dis_conv.log`、`cv_dis_encwriters.log`、`cv_dis_399f4.log`、`cv_callers_enc.log`、`cv_callers_conv.log`、`cv_ram_probe.py/.log`、`cv_window_trace.py`、`cv_trace_*_fast.log`、`cv_fast100*.log`、本卡。
