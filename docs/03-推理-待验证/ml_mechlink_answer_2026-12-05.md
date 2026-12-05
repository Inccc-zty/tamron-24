# mechlink-hunter 答案卡：波轮机械联动假设判别（2026-12-05）

> 执行：general-purpose-1 / mechlink-hunter。固件 `fw_F051_ver03.bin`；新文件全部 `ml_` 前缀，未改老脚本、未碰硬件/固件写入。
> 判据：运动学 + 结构/产品证据 + 静态穷尽；结论限定 Ver.03 + 当前建模输入，不写"100% 不在固件内"。

## 0. 给裁判的结论（先给）

**证伪：E1（窗口内任意档位快且准）不可能由"波轮机械联动光圈叶片/传感器 → 固件读 TIM3_CNT 当目标"解释。**

三条独立理由：

1. **结构上没有可联动的"镜头波轮"**。腾龙官方 F051 规格与 AlphaShooters/DCFever/人民网评测一致：F051 镜身**只有对焦环**，无光圈环、无任何开关/拨盘/按键（Aperture ring = No；"There are no switches or dials on the lens"；"镜身上除了手动对焦环以外，便再没有任何按键或锁掣"）。用户本人 2026-09-30 22:55 更正"镜头没有光圈环，输入只有波轮和预览按钮"（`蒸馏交接_腾龙24光圈提速.md:49,54,919`）。即便"波轮"指机身侧控制拨盘，E-mount 的设计前提就是**取消机械光圈/对焦联动**，机身与镜头间只有电子触点；不存在跨卡口的机械传动。产品资料：tamron.com/global/consumer/lenses/f051/spec.html、tamron.com.cn/cameralens/products/f051、alphashooters.com/?p=28642、dcfever.com/news/readnews.php?id=27316。

2. **用户第一手现象反向排除机械直连**。C6 "光圈速度跟不上搓拨盘的速度"、D2 "搓得比光圈快时能感觉到延时"：机械直连时叶片应随拨盘同步，不会有稳定滞后。C7 "每档之间有可感知的间隔，索尼上也这样"：机械直连是连续随动，不会形成等间隔离散档步。E1 的"任意档都准"若靠机械直连，则无需固件目标域，但下面第 3/4 条显示这条 CNT 通道既不能被命令写入任意值，也不产生驱动动作。

3. **固件静态穷尽：TIM3_CNT 不是任意输入通道**。TIM3(0x40000400) 是正交编码器模式（SMCR=3、CCMR1=0x0101，`0x080331D4→0x0802F6F4`），其 CNT 全固件只有两条写路径：`0x080331E0`（清零）与 `0x080331FE`（写 CNT）；后者唯一调用者 `0x0803A6F2`，值取自 `LENS+0x1C`（`0x20007A30`）。`LENS+0x1C` 全固件仅 2 个写者：`0x08034DD4`（boot 固定 home）与 `0x0803A71A`（mode0 时写 conv 当前编码器值），**没有波轮/命令写者**。CNT 读封装 `0x080331F4` 仅 2 个调用者（`0x0802E9D8`、`0x08036226`），后者是 mode1 的 `[+0x12]` 采样源。证据：`ml_call_331fe.log`、`ml_call_331f4.log`、`ml_call_2f3b8.log`、`ml_ref_lens1c.log`、`ml_dis_a6f2.log`。USART2(0x40004400) 是外部命令入口，帧目标字段 `0x20001DD2` 的 6 条 ref 全在协议 handler（`ml_ref_1dd2.log`），与 CNT/APER 目标无连接，与 cv/nat 答案卡一致。

4. **输入中断形态排除编码器式波轮**：VTOR 0x08004200 表中 EXTI0/1/2/4、EXTI9_5、EXTI15_10 全部指向默认自旋 handler（`0x0804E4xx`）；唯一有实体的 EXTI3 `0x08032033` 下游是 `0x0802E380` 类派发并立即 `NVIC ICER(9)` 关中断，由 `0x080341A0/0x080341E0` 工厂/初始化路径重新使能，不是连续拨盘编码器。证据：`ml_input_probe.py/.log`、`ml_dis_irq25.log`、`ml_dis_dummyirq.log`、`ml_irq_reenable.log`。

## 1. 判别实验（运动学，不冒充墙钟）

复用 `su_mech_boot.py`（不改老脚本），输出重定向为 `ml_` 日志：

| 场景 | CNT | s12/tgt | pos(APER+0x2C) | PWM 次数 | 分批 steps | 判定 |
|---|---:|---|---:|---:|---:|---|
| 外力写 CNT=800（"机械联动"最好情形） | 800 | 800/800 | 0 | 0 | 0 | 目标跟位置，但**无驱动、pos 不跟随**，不是一次到位动作 |
| 帧目标 `0x20001DD2=800` | 15027 | 15027/15027 | 0 | 0 | 0 | 帧目标不进目标域 |
| 外力 CNT=800 + force-mode1(case7) | 17511 | 17511/17511 | 17511 | 0 | 0 | `0x0803A6F2` 把外力 800 **覆盖回固定 home 17511**，任意机械位置被抹掉 |

日志：`ml_wheelcnt800.log`、`ml_frame800.log`、`ml_mode1cnt800.log`。
**关键**：机械联动假设要求的"mode=1 直驱 + 分批数=1 + pos==tgt"没有出现；CNT=800 只改了目标读数，pos 仍 0、PWM=0、steps=0。case7 下甚至反向覆盖。因此该通道只能解释 A6（开机机械回位+固件确认），不能解释 E1。

## 2. 与既有结论的关系

- 与 `su_机械启动瞬间答案卡_2026-12-05.md:9-12` 一致：CNT→目标链真实存在，但它是"机械位置→目标"读数链，不是命令入口。
- 与 `cv_target744c_answer_2026-12-05.md:8-13` 一致：`POS+0x70/+0x84` 是传感器绝对位置，写入者是 `0x08035F8C/0x0803E730`，无协议 handler 写入；与波轮无关。
- 与 `kh_运动学判据重判_mode1_2026-12-05.md:119,140-146` 一致：TIM3 是机械编码器，case7 只跳固定标定位；E1 仍缺"命令→目标"入口。

## 3. unknown（不写过头话）

- 用户"镜头自带预览按钮"与 F051 产品资料"无按键"措辞不一致；可能指机身预览/DOF 键，未获第一手澄清。
- 真机是否存在未公开的镜内第二 MCU 直接驱动光圈机构（不经本固件），本环境无法观测；但这与"波轮机械联动"不是同一机制，本卡不否定该 unknown。
- 波轮若为机身拨盘，其到镜内的帧序列/多帧状态机是否能在别处进目标域，仍属 `nat_native_answer` 明列的 unknown；本卡只否证"机械位置通道解释 E1"。

## 4. 复现

```bash
cd PROJECT_ROOT/提速固件开发_v2/03_仿真环境
export PYTHONPATH=PROJECT_ROOT/tools/_pydeps
python ml_input_probe.py > ml_input_probe.log 2>&1
python fw_static_ref_probe.py call 0x080331FE
python su_mech_boot.py --tag ml_wheelcnt800 --set-cnt 800 --set-at 0.06 --sample-move --ticks 20 > ml_wheelcnt800.log 2>&1
python su_mech_boot.py --tag ml_frame800 --frame-target 800 --sample-move --ticks 20 > ml_frame800.log 2>&1
python su_mech_boot.py --tag ml_mode1cnt800 --set-cnt 800 --set-at 0.06 --force-mode1 --sample-move --ticks 20 > ml_mode1cnt800.log 2>&1
```

交付：`ml_mechlink_answer_2026-12-05.md`（本卡）、`ml_input_probe.py/.log`、`ml_call_331fe.log`、`ml_call_331f4.log`、`ml_call_2f3b8.log`、`ml_ref_lens1c.log`、`ml_ref_1dd2.log`、`ml_dis_a6f2.log`、`ml_dis_other_timers.log`、`ml_dis_irq25.log`、`ml_dis_dummyirq.log`、`ml_irq_reenable.log`、`ml_wheelcnt800.log`、`ml_frame800.log`、`ml_mode1cnt800.log`。
