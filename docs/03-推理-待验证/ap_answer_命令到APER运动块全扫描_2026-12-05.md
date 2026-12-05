# aper-hunter 答案卡：机身命令 → APER 运动块全扫描（2026-12-05）

> 执行：general-purpose-3（aper-hunter）。固件 `fw_F051_ver03.bin`。新文件一律 `ap_` 前缀；未改老脚本、未碰硬件/ETZ21/固件写入。
> 盲区修正：gp6 的 cmd 扫描只 hook 了 `0x200027A0` 与 `APER+0x20`；且 boot 后 `DEV_STATE=2`，type03 handler（门控要求 `==1`）被跳过。本轮 hook 整个 `[0x20006DD4,0x20006F20]`，并把 DEV 置 1/2 两种门控都跑。

## 0. 给裁判的结论（严格限定）

1. **抓到一个此前全队都漏掉的真实写点**：cmd `0x03`（messageType 0x03）在 body 标志满足条件时，由 `0x0803C07C` 写 `APER+0x3C = 1`。这是「命令 → APER 运动块」的直接写入，静态可达 + 动态双证。触发条件（反汇编 `0x0803BF44`–`0x0803C080`）：`body[0xE]`（`ldrh` 即 p[14..15]）== 7 或 9，或 `body[0xD]` bit3 == 1；实测 p[13]=0x08 / p[14]=7,p[15]=0 / p[14]=0xFF 均触发。
2. **但它不是用户要找的「档位→动作」入口**：全扫描（256 命令 × 6 形状/门控 + 356 组多帧序列）中，`APER+0x0D`、`+0x20`、`+0xA8`、`+0xAC`、`+0xBC`、`+0xC0`、`+0xC8`、`+0xCC`、`+0x124`、`+0x128`、`+0x159` 的命令写入数均为 **0**。唯一命令写入是 `+0x3C`。
3. `+0x3C` 确有运动学因果效应但不足以跑通 A：消费者 `0x08036D6C`（跳过 `0x08036D74-84` 的 `0x23*+0xAC/+0x13C → +0x138` 缩放）与 `0x08039D48`（置 `+0x0E=0`）。受控 native 调用 `0x08036D21(APER)`：`+0x3C=0 → +0x138=3`，`+0x3C=1 → +0x138=1`。但在 `--frame,--phase` harness 下，触发帧与不触发帧的 `pos=17592 / tgt=0 / PWM=608 / arr=0 / steps/sidx` 轨迹一致（到 t=108 逐拍相同），仍是空转、无 `pos==tgt`。
4. **字段纠错（必须写进纠错清单）**：任务简报称 `+0xCC` 由 `0x080362BE` 写，实际 `0x080362BE` 写的是 **`+0xC8`（target−prev）**；`+0xCC=|Δtarget|` 的真写者是 **`0x080362EE`**（`rsbs r0,[r4,#0xC8]` 后 `str r0,[r4,#0xCC]`），`0x08036D26` 读它。该写者在 harness 内跑了 131 次，全部来自运动初始化，非命令。
5. 不写「100% 不在固件内」：结论限定 Ver.03 + 当前已建模输入（帧整备/校验/分派、单帧/多帧、DEV 1/2、4 种 payload 形状）。未建模的真实 handshake 硬件应答、第二 MCU/DMA 直写、PHASE=6 自然驱动者仍 unknown。

## 1. 静态证据

- `ap_static_reach.log`：从分派表 `0x0804C568` 的 0x00–0x7F 共 128 槽（41 个唯一 handler）精确函数起点反汇编 + 直接 BL 递归（深度≤3），前向追踪 `0x20006DD4` 基址。结果：只有 cmd `0x03` handler `0x0803BED6` 命中 1 个 APER 写（`pc=0x0803C07C, off=0x3C`），其余 42 个入口全 0；关键动作字段命中 0。
- `ap_static_aper.log`：全局 109 个可解析 store + 9 个 `0x20006DD4` 字面量池。APER 写者集中在 `0x08035CE6 / 0x08036218 / 0x08036292 / 0x08036448 / 0x08036554 / 0x080365D6 / 0x08036604 / 0x08036C54 / 0x080399F4 / 0x08039C84 / 0x08039D56 / 0x0803A6D4 / 0x0803BED6` 等运动/状态函数；`+0x20` 写者只在运动域（`0x080362A8/0x080362B6/0x0803A6F8` 等），协议 handler 内 0 个。
- 静态盲区明示：`0x0802DF5C/0x0802E046` 等经 `0x20001C4C` vtable `blx rN` 的间接调用无法静态展开，已用动态全块 hook 交叉验证。

## 2. 动态证据

- `ap_cmdscan_aper.py` / `ap_cmdscan_aper.log`：cmd `0x00–0xFF` × {DEV=1/2} × {gp6,ones,zeros,t03,t03b} 共 1536 次注入，hook 全块。唯一 APER 写：DEV=1、cmd=0x03、ones 形状，`pc=0x0803C07C, off=0x3C, sz=1, val=1`。DEV=2 时 cmd 0x03 零写（门控关闭）——gp6 的负结果有一半来自这个前提。
- `ap_seqscan_aper.py` / `ap_seqscan_aper.log`：握手累计（0B/0D/14/0A/19）+ 0x03/0x1B、18×18 命令对、握手三帧+命令共 356 组序列。APER 写仍只有 cmd 0x03 的 `+0x3C`；握手帧本身 0 写；cmd 0x0A 会把 DEV 从 1 翻到 2（后续 type03 门控关闭），这是多帧状态的真实新事实。
- 分派表合法性：`0x0804C568+cmd*4` 仅 0x00–0x7F 是 handler 指针，0x80–0xFF 已越界进入代码/数据；全 cmd 扫描仍跑完以对照，无额外命中。

## 3. 运动学与复现

- 基线：`NAT_FLAGS=--frame,--phase NAT_TGT=350 NAT_K=0.02 AP_B13=3 AP_B14=0 python -u ap_kin_probe.py fw_F051_ver03.bin 250 350 0.02 > ap_kin_b14_0.log`（`RESULT final=23 tick=616 mode=1 arr=0 ramp=608 pwm=608 pos=17592 tgt=0`）。
- 触发：`AP_B13=11`（body[0xD] bit3=1）同参数运行，日志 `ap_kin_b13_11.log` 在 t=108 前与基线逐拍一致；之后 harness 进入长循环未完（forced-PHASE 人造前提下的未知，不作 firmware 结论）。
- 受控字段语义探针（Python 设初值后 native call `0x08036D21`，非喂目标）：`+0x3C=0 → +0x138=3`；`+0x3C=1 → +0x138=1`。
- 触发条件单帧实测：p[13]=0x00,p[14]=0x07,p[15]=0x00 → `+0x3C=1`；p[13]=0x00,p[14]=0x09,p[15]=0x00 → `+0x3C=1`；p[13]=0x08 → `+0x3C=1`；p[13]=0x03,p[14]=0x00,p[15]=0x10 → 0。

## 4. 交付文件

`ap_static_aper.py/.log`、`ap_static_reach.py/.log`、`ap_cmdscan_aper.py/.log`、`ap_seqscan_aper.py/.log`、`ap_kin_probe.py`、`ap_kin_b14_0.log`、`ap_kin_b14_7*.log`、`ap_kin_b13_11.log`、本卡。未改任何老脚本。
