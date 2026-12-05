# native-hunter 答案卡：机身帧 → 目标字段 → APER+0x20 的 native 全流程（2026-12-05）

> 执行：general-purpose-6（native-hunter）。固件 `fw_F051_ver03.bin`；新文件 `nat_` 前缀，未改老脚本、未碰硬件/ETZ21/固件写入。
> 判据：运动学（PWM 数、分批/上层序列、到位 arr、pos/tgt、ramp），不用人造 tick<151 基线。

## 0. 给裁判的结论（严格限定，不写绝对否定）

**在 Ver.03 镜像 + 当前已建模输入下，native 流程跑不出 A：帧能写 `0x20001DD2`，但没有任何已观测/已建模的固件路径把该值转进 `0x200027A0`，更没有路径把档位转成 `APER+0x20`；动作是被硬件/编码器参考系驱动的空转。**

关键新事实（对既有判据前提有修正）：
1. `t_enc.py:340` 写的 `0x200027A0` **不是机身帧目标字段**，它不是命令输入，而是元数据字段（唯一 literal 在 `0x0804726C`，即字段表 `0x08047248` 的索引1项；`proto_spec.md:253,259-261` 已标为静态元数据）。固件代码对该地址静态 ref=0（`nat_meta_pool.log:1,7`）。因此过去所有"机身目标=350 → mode=0"的基线都是 Python 造出来的，不是 native 流程。
2. 真正被协议帧写入的是 `0x20001DD2`（type03 handler `0x0803BF8A` / cmd `0x1B` handler `0x0803C800`；`nat_ref_1dd2.log`、扫描 `nat_cmdscan_all.log:29`）。native 注入 0/350/384/500/800/1000/1500/65535 八档后，`0x20001DD2` 随帧变化，`0x200027A0` 恒 0、APER+0x20 终值恒 0（`nat_frame_phase_*.log`，每档 `NAT frame inject` 第5项变化、第6/7项恒 0）。
3. 因此 `0x080399F4`（模式判断）在 native 下读到的是 0，写 mode=1；而不是过去 Python 喂 350 得到的 mode=0。`0x0803BFB2`/`0x0802E11E` 之外，运动链对 `0x20001DD2` 读取 0 次（`NAT R_frame n=3`，全在 t=0 帧处理内；`nat_frame_phase_350.log:105`）。
4. **没有抓到 A 位点**：native 帧 + 人为放行 PHASE=6（仅为了驱动主循环）下，八档结果逐字节一致：`final=0x23, tick=616, mode=1, steps=1, sidx=1, b8=4379, arr=0, ramp=608, PWM=608, pos=17592, tgt=0, mp=9866`（`nat_frame_phase_350.log:125-126`、其余七档同）。PWM=608 但 arr=0、不到点，是空转；无分批（`上层 0x00→0x17` 一次走完），不满足 `pos==tgt` 与运动学判据。
5. 仅放行 PHASE 而不喂目标/不喂 bootstrap，运动启动 608 次，APER+0x20 的 writer PC 集合只有 `0x0802E926 / 0x080362A8 / 0x08039A44 / 0x0803A6F8`（`nat_frame_phase_350.log:88`）：初始化清零、mode=1 取 TIM3_CNT 当前位、case7 标定位。**没有 `0x080362B6` 之外的档位→目标转换，值等于机身档位的写入 0 次**（`:110`）。
6. 正对照恢复原 t_enc 的人造前提后仍复现 `tick=150, ramp=64, PWM=143, pos=0, mp=38, tgt=38, final=0x1D`（`nat_artificial_350.log:130-131`），证明新脚本没有破坏 harness；差异完全来自移除的三处注入。

### 0.1 停在哪一环（明示，不再细化实验）
- **第一环就停**：native 帧确实由固件帧整备/校验/分派写到 `0x20001DD2`（八档随帧变），但 `0x200027A0` 除 t=0 清零外**没有被写入成功**（`NAT W_in n=1 pc=0x0802E926`；八档 `NAT frame inject` 第6项恒 0）。原因不是"写进去没消费者"：`0x200027A0` 在 Ver.03 中只有一处元数据 literal、运行时 ref=0（`nat_meta_pool.log:1,7`），cmd `0x00..0xFF` 单帧扫描 0 条写它；`0xEE000920` 描述符 literal=0。即当前已建模输入里，帧消费者根本不产这个字段。
- **第二环也没有**：即使 Python 一次性直接写 `0x200027A0`（`--direct`），APER+0x20 仍无档位来源；`0x080399F4` 只读它判 0/0xFFFF 写 mode，不 copy 到目标域。native 下它恒 0 ⇒ mode=1 ⇒ APER+0x20 只由 `0x080362A8/0x0803A6F8` 取 TIM3_CNT/标定位反复重写（`nat_frame_phase_350.log:88`），八档一致。
- **正对照口径**：`nat_artificial` 恢复目标/PHASE/bootstrap 后复现到位，说明 t_enc 的 bootstrap 是 Python 电机模型必需的 kick + 喂目标的人造前提，**不是固件缺陷证据**；native 的 608 次 PWM/0 次 arr 是空转，不可用作"固件动作慢"或"固件无路径"的单据。

## 1. PHASE 也是人造前提

- native 帧注入后不强制 PHASE：`final=0x00`、上层序列 0 段、ramp/PWM=0（`nat_frame_350.log:81-82`），PHASE 只有 boot 写入 0（`NAT W_phase n=1, pc=0x08033736`，`:65`）。
- 静态 PHASE 写者 4 处（`nat_ref_phase.log`），其中写 6 的函数 `0x08033776` 内的 `0x080337F6`；其直接 BL 调用者 = 0，字面量池函数指针 = 0（`nat_call_33776.log:2`）。真机谁自然驱动 PHASE=6 = **unknown**，不写"固件内不存在"。

## 2. 静态/动态穷尽范围

- 静态：`0x200027A0` literal 仅 1 处元数据、ref=0；`0x20001DD2` 只有 6 条 ref，全部在协议 handler `0x0803BED6`/`0x0803C7D0` 内（`nat_ref_1dd2.log`）；`0x20001DD0±4` 的 60 条 ref 全部在协议 handler/字段解析区（`nat_ref_1dd0.log`），没有任何 `move_start`/斜坡代码读它。
- 动态：固件自己的 `0x08034988` 帧整备 + `0x0803D2D0` 校验分派注入 F020 帧；cmd `0x00..0xFF` 单帧扫描写目标字段命中仅 cmd `0x1B` 写 `0x20001DD2`，0 条写 `0x200027A0`/`0x20006DF4`（`nat_cmdscan_all.log:69`、`nat_cmdscan_all2.log:193`、`nat_cmdscan_probe.log` 尾部）。描述符 `0xEE000920` 在固件中 literal=0（`nat_meta_pool.log:4`），即没有"用命令直接写字段1"的现成入口。

## 3. 缺失环节（明确写出，不裸 unknown）

要跑通 A，需要补以下至少一个已建模输入，当前仿真均缺：
1. 能让固件把 `0x20001DD2`（或另一机身字段）写入 `0x200027A0`/`APER+0x20` 的**多帧状态序列或另一命令处理分支**——单帧 0x00–0xFF 已排除，多帧组合状态机未穷尽；
2. 自然把 PHASE 推到 6 的调用者/硬件事件——`0x08033776` 静态直接调用者 0，真机调度 unknown；
3. 未建模的硬件信号/第二颗 MCU 对 TIM3_CNT 或斜坡目标域的直接写入——本环境只有 Python 模型编码器，真实机械/电气链路 unknown。

**不写"100%不在固件内"**：结论限定 Ver.03 + 当前已建模输入。真机 0–5s 双向帧 + SWD 写 `0x20006DF4` 溯源仍可推翻/补齐。

## 4. 复现

```bash
cd PROJECT_ROOT/提速固件开发_v2/03_仿真环境
export PYTHONPATH=PROJECT_ROOT/tools/_pydeps
NAT_FLAGS=--frame NAT_TGT=350 NAT_K=0.02 python -u nat_native.py fw_F051_ver03.bin 250 350 0.02 > nat_frame_350.log 2>&1
NAT_FLAGS=--frame,--phase NAT_TGT=500 NAT_K=0.02 python -u nat_native.py fw_F051_ver03.bin 250 500 0.02 > nat_frame_phase_500.log 2>&1
NAT_FLAGS=--artificial NAT_TGT=350 NAT_K=0.02 python -u nat_native.py fw_F051_ver03.bin 400 350 0.02 > nat_artificial_350.log 2>&1
python -u nat_cmdscan_all.py fw_F051_ver03.bin 0x00 0x40
python -u nat_cmdscan_all.py fw_F051_ver03.bin 0x41 0xFF
python fw_static_ref_probe.py call 0x08033776
```

交付文件：`nat_native.py`、`nat_cmdscan_all.py` 及 `nat_*.log`/本卡；裁判可据此重审 `kh_运动学判据重判_mode1_2026-12-05.md` §9-10 与 §0 前提限定。
