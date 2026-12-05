# gp4 判别答案卡：case7 自然入口 / mode=1 驻留 / 任意档位覆盖（2026-12-05）

执行：general-purpose-4。固件 `fw_F051_ver03.bin`，环境 `03_仿真环境`。新脚本/日志均 `res_gp4_` 前缀，未改老脚本、未碰硬件/固件写入。

## 0. 一句话结论

裁判指出的关键点**一半成立、一半被证否**：`mode=1` 确实会在开窗后驻留（开窗点只调一次 `0x080399F4`），但机身写任意档位**进不了 mode=1 的目标域**——`APER+0x20` 被固化在硬件标定值 17512，`pos≠tgt`、无分批、上层停 0x15。所以“窗口内任意档位快且准”仍不成立；缺口明确在**目标域写入环节**，不是 case7 进不去，也不是 mode 驻留不住。

## 1. 实验 1：case7 为什么自然命中 0 次

- 基线 `res_gp4_whk_natural_baseline.log`：1000 loop，`AB00/AB08/36F48/36F52/3622A/B29E/B29E_call_AAEC/wrap_case7` 全部 0；`399F4` 2 次、`A6D4` 1 次。
- 补 `PHASE=6` 或 `ST+4=6` 仍 0（`res_gp4_whk_natural_st4_6.log`）；故不是裁判担心的“仿真没跑冷启动”，而是**入口任务未被调度**。
- 静态闭合：`0x08049D5A`（FCADJ 校准任务）`0x08049D62` 读 `ST+4`，`cmp #6`；`0x08049DB0` 写 `ST+0x38=1`，`0x08049DBE` 经 `0x0802E046(slot1,case7)` → 分派器 `0x08033A8E` → `0x08033AEE` → `0x0803B29E` → `0x0803B38E` → `0x0803AAEC` → `0x0803AB00`。`0x0803AB00` 无其它静态调用者（`res_gp4_callers_2e046.log:605-615`）。
- 动态验证：直接经 vtable 分派器 `0x08033A8E(7,0,ST,0)` 后整链各 1 次命中，`36F52` 写 mode=1、`A6D4` 写 pos=tgt=17512、steps=0（`res_gp4_case7_dispatch.log:7-42`）。
- 注意：调用 FCADJ 任务 `0x08049D5A` 本身在仿真里只走到 case0x21 就提前返回（`FCADJ ret=2`，`res_gp4_case7_trigger_st4_6_v2.log`），**真实机身由谁调度该任务 = unknown**，需 SWD/帧证据，不能据此说“固件内不存在”。
- 两次触发时机对照：case7 若在开窗瞬间之前命中（`res_gp4_case7_dispatch.log:45-49`），下一拍 `SM3FN` 的 one-shot 走 `0x08039E22→0x080399F4`，mode 写回 0、pos/tgt 清零；只有在 one-shot 消耗后命中才能驻留。`t_enc` 内 t=10 经 vtable 分派器触发时 `call()` 未在限内返回（`res_gp4_mode1_vtable_500b.log:95`，harness 限制，unknown），故驻留实验用等价的 RAM 终态直接注入（mode=1 / +0x12=+0x20=17512 / steps=0）。

## 2. 实验 2：mode=1 驻留 + 机身任意档位

`t_enc.py` 闭环，t=10 置 mode=1（直接写或 vtable case7 等价），此后每拍写 `0x200027A0=500`：

| 观测 | 结果 | 出处 |
|---|---|---|
| 0x080399F4 命中 | 2 次，全在开窗前后（t<=6），t=10 后 0 次 | `res_gp4_mode1_direct_500.log:89-91` |
| mode 驻留 | t=10..299 恒 1 | 同上 `:95` |
| 强制 t=50 调 0x080399F4 | mode 立即写回 0（第 3 次 mode 写），目标字段 500 | `res_gp4_mode1_direct_500_call399.log:89-96` |
| 机身档位覆盖 APER+0x20 | **失败**：触发后 295 次写入中 290 次为 17512；+0x12 也 17512 | `res_gp4_mode1_direct_500.log:92-94` |
| pos / tgt / arr | -80 / 17512 / 0；上层停 0x15 | 同上 `:95,128-130` |
| 运动学判据 | PWM=298、arrchk=296、分批(+0D 0→1)=0，全空转 | 同上 `:96,129` |
| 1000 档复验 | mode 恒 1、APER+0x20 仍 17512、pos=-80≠tgt、分批=0、PWM=98 | `res_gp4_mode1_direct_1000.log:92-109` |
| 对照（mode=0） | PWM=143、arrchk=63、分批=1、上层 0x1D、tgt=38 | `res_gp4_mode1_ctrl.log:106-113,132` |

## 3. 判定

- **[成立]** 裁判的“开窗后不再调 0x080399F4 ⇒ mode=1 可驻留”。
- **[成立]** case7 整条 vtable 链在固件内完整，可瞬时写 mode=1 / pos=tgt=17512 / steps=0。
- **[证否]** “mode=1 + 任意档位 ⇒ 快且准”。差在目标域：`0x200027A0`（机身档位）没有成为 mode=1 的 `APER+0x20` 源；`0x0803629E..A8` 取 `[+0x12]`，硬件读数写者 `0x0803622A`，case7 又固化 17512。驻留只让激进 profile（gain=6000）空转，不产生到位。
- **[unknown]** 真机是否/何时调度 FCADJ 任务、case7 在 0–5s 是否命中；需 SWD/双向帧，不作“100% 不在固件内”的断言。

## 4. 复现命令

```bash
cd PROJECT_ROOT/提速固件开发_v2/03_仿真环境
export PYTHONPATH=PROJECT_ROOT/tools/_pydeps
python res_gp4_case7_trigger.py fw_F051_ver03.bin --st4 6 --target 350 --ticks 20 --dispatch
python res_gp4_mode1_resident.py fw_F051_ver03.bin 300 350 0.02 --direct --mode1-at 10 --target 500
python res_gp4_mode1_resident.py fw_F051_ver03.bin 300 350 0.02 --no-mode1 --target 500
python res_gp4_mode1_resident.py fw_F051_ver03.bin 100 350 0.02 --direct --mode1-at 10 --target 500 --call399f4-at 50
```
