# gp4 判别答案卡：case7 自然入口 / mode=1 驻留 / 任意档位覆盖（2026-12-05）

执行：general-purpose-4。固件 `fw_F051_ver03.bin`，环境 `03_仿真环境`。新脚本/日志均 `res_gp4_` 前缀，未改老脚本、未碰硬件/固件写入。

> **前提限定（2026-12-05 裁判/team-lead 口径更新）**：以下所有动态结果都建立在 `t_enc.py` 的人造前提上——`t_enc.py:337` Python 强制 `PHASE=6`、`:340` Python 每拍写 `0x20002780+0x20`、`:345-353` 直接喂 bootstrap；`whk_natural.py` 同样由 harness 写 PHASE/ST4 并绑定设备。**动态负结果只能限定为“在本仿真建模前提下未复现”，不可外推为固件 native 路径必然否定**；静态结论（调用链、写者、常量、窗口 mode 重算点）不受此限制。终判以 gp6 native 全流程为准。
>
> **字段纠错（gp6 native 实证，gp1 复核）**：我此前把 `0x200027A0`（=`0x20002780+0x20`）称作“机身目标字段”是**错的**。它实际上是静态元数据（静态 ref=0，唯一 literal `0x0804726C`）。真正的机身帧目标是 `0x20001DD2`（ref=6，全在协议 handler `0x0803BF8A/0x0803C800`）。因此本卡实验 2 中每拍写的 `0x200027A0` 只能标为 **Python 注入的元数据字段**，不能视为机身档位下达；相关负结果对 native 目标下达链的证明力进一步下降。

## 0. 一句话结论（限定于上述仿真前提）

静态链路上，裁判指出的关键点**驻留机制成立**：`0x080399F4` 只在开窗点调用一次，之后不再调，`mode=1` 可驻留；case7 vtable 链完整可达。但在现有 t_enc 建模下，Python 注入的元数据字段 `0x200027A0` **未能进入 mode=1 的目标域**——`APER+0x20` 被固化为 17512，`pos≠tgt`、无分批、上层停 0x15；且真正的机身帧目标 `0x20001DD2` 在这些实验中根本没有注入。这是**仿真前提下的负结果**，不能写成“固件内无位点”或“软件路穷尽”。

## 1. 实验 1：case7 为什么自然命中 0 次

- 基线 `res_gp4_whk_natural_baseline.log`：1000 loop，`AB00/AB08/36F48/36F52/3622A/B29E/B29E_call_AAEC/wrap_case7` 全部 0；`399F4` 2 次、`A6D4` 1 次。
- 补 `PHASE=6` 或 `ST+4=6` 仍 0（`res_gp4_whk_natural_st4_6.log`）；在本 harness 中是**入口任务未被调度**；native 全流程是否调度该任务仍 unknown（见前提限定）。
- 静态闭合：`0x08049D5A`（FCADJ 校准任务）`0x08049D62` 读 `ST+4`，`cmp #6`；`0x08049DB0` 写 `ST+0x38=1`，`0x08049DBE` 经 `0x0802E046(slot1,case7)` → 分派器 `0x08033A8E` → `0x08033AEE` → `0x0803B29E` → `0x0803B38E` → `0x0803AAEC` → `0x0803AB00`。`0x0803AB00` 无其它静态调用者（`res_gp4_callers_2e046.log:605-615`）。
- 动态验证：直接经 vtable 分派器 `0x08033A8E(7,0,ST,0)` 后整链各 1 次命中，`36F52` 写 mode=1、`A6D4` 写 pos=tgt=17512、steps=0（`res_gp4_case7_dispatch.log:7-42`）。
- 注意：调用 FCADJ 任务 `0x08049D5A` 本身在仿真里只走到 case0x21 就提前返回（`FCADJ ret=2`，`res_gp4_case7_trigger_st4_6_v2.log`），**真实机身由谁调度该任务 = unknown**，需 SWD/帧证据，不能据此说“固件内不存在”。
- 两次触发时机对照：case7 若在开窗瞬间之前命中（`res_gp4_case7_dispatch.log:45-49`），下一拍 `SM3FN` 的 one-shot 走 `0x08039E22→0x080399F4`，mode 写回 0、pos/tgt 清零；只有在 one-shot 消耗后命中才能驻留。`t_enc` 内 t=10 经 vtable 分派器触发时 `call()` 未在限内返回（`res_gp4_mode1_vtable_500b.log:95`，harness 限制，unknown），故驻留实验用等价的 RAM 终态直接注入（mode=1 / +0x12=+0x20=17512 / steps=0）。

## 2. 实验 2：mode=1 驻留 + Python 注入元数据档位（非机身帧目标）

`t_enc.py` 闭环，t=10 置 mode=1（直接写或 vtable case7 等价），此后每拍写 `0x200027A0=500/1000`——**该地址是静态元数据，不是机身帧目标 `0x20001DD2`**：

| 观测 | 结果 | 出处 |
|---|---|---|
| 0x080399F4 命中 | 2 次，全在开窗前后（t<=6），t=10 后 0 次 | `res_gp4_mode1_direct_500.log:89-91` |
| mode 驻留 | t=10..299 恒 1 | 同上 `:95` |
| 强制 t=50 调 0x080399F4 | mode 立即写回 0（第 3 次 mode 写），元数据字段 500 | `res_gp4_mode1_direct_500_call399.log:89-96` |
| 元数据字段覆盖 APER+0x20 | **失败**：触发后 295 次写入中 290 次为 17512；+0x12 也 17512（真正的帧目标 `0x20001DD2` 本实验未注入） | `res_gp4_mode1_direct_500.log:92-94` |
| pos / tgt / arr | -80 / 17512 / 0；上层停 0x15 | 同上 `:95,128-130` |
| 运动学判据 | PWM=298、arrchk=296、分批(+0D 0→1)=0，全空转 | 同上 `:96,129` |
| 1000 档复验 | mode 恒 1、APER+0x20 仍 17512、pos=-80≠tgt、分批=0、PWM=98 | `res_gp4_mode1_direct_1000.log:92-109` |
| 对照（mode=0） | PWM=143、arrchk=63、分批=1、上层 0x1D、tgt=38 | `res_gp4_mode1_ctrl.log:106-113,132` |

## 3. 判定

- **[成立]** 裁判的“开窗后不再调 0x080399F4 ⇒ mode=1 可驻留”。
- **[成立]** case7 整条 vtable 链在固件内完整，可瞬时写 mode=1 / pos=tgt=17512 / steps=0。
- **[仿真前提下未复现，native 仍 open]** “mode=1 + 任意档位 ⇒ 快且准”在本 t_enc 建模下未复现，且本实验写的不是真帧目标 `0x20001DD2`。静态依据：`0x0803629E..A8` 取 `[+0x12]`，其唯一写者 `0x0803622A` 为硬件读数，case7 又固化 17512；动态表现是激进 profile（gain=6000）空转、不到点。**不能据此断言 native 固件无路径**：缺的是 native 全流程中 `0x20001DD2`（帧目标）→`APER+0x20` 的建模。
- **[unknown]** 真机是否/何时调度 FCADJ 任务、case7 在 0–5s 是否命中；需 SWD/双向帧，不作“100% 不在固件内”的断言。
- **[gp6 native 交叉证据]** `nat_native_answer_2026-12-05.md:6-33`、`nat_frame_phase_350.log:88,105,125-126`：native 八档帧确实写 `0x20001DD2`，但该字段读取只在帧处理/回显（`0x0802E11E`/`0x0803BFB2`，t=0），`move_start`/APER 链 0 次；`APER+0x20` writer 仅清零、`0x080362A8`、`0x08039A44`、`0x0803A6F8`，无帧来源新写者。native mode=1 来自 `0x200027A0==0` 触发的 `0x080399F4`，不是 case7 驻留。gp6 未 hook case7，故 case7 native 调度仍 unknown。

## 4. 复现命令

注意：脚本 `--target N` 写入的是 `0x200027A0`（静态元数据），**不是**机身帧目标 `0x20001DD2`；复现的只是 harness 负结果。

```bash
cd PROJECT_ROOT/提速固件开发_v2/03_仿真环境
export PYTHONPATH=PROJECT_ROOT/tools/_pydeps
python res_gp4_case7_trigger.py fw_F051_ver03.bin --st4 6 --target 350 --ticks 20 --dispatch
python res_gp4_mode1_resident.py fw_F051_ver03.bin 300 350 0.02 --direct --mode1-at 10 --target 500
python res_gp4_mode1_resident.py fw_F051_ver03.bin 300 350 0.02 --no-mode1 --target 500
python res_gp4_mode1_resident.py fw_F051_ver03.bin 100 350 0.02 --direct --mode1-at 10 --target 500 --call399f4-at 50
```
