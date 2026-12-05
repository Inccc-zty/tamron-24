# 结果卡 P15（vtable-hunter）— iris vtable 方法11 的真实 blx 触发链

**日期**：2026-12-04　**执行**：general-purpose-2（vtable-hunter）
**证据**：【反汇编】穷举 + 【实证】unicorn boot/自检/homing 动态 hook
**固件**：`fw_F051_ver03.bin`（391168 B）
**新脚本**（03_仿真环境，未改老脚本）：`gp_vt_boot_trace.py`、`gp_vt_selftest.py`、
`gp_vt_selftest2.py`、`gp_vt_hwack.py`、`gp_vt_flow_debug.py`

---

## 卡片字段

```
假设：P14 发现 boot 后 RAM 有 iris vtable 指针，但仿真闭环 331 条 blx reg 命中 0 次；
      需定位方法11 到底何时被 blx，以及这条链能否产出"任意档位快速且准"的动作。

结果（成立）：
  - 【反汇编】方法11 的唯一 blx 点是 wrapper 0x0802E046 内的 0x0802E072：
      0x0802E064 ldr r3,[pc] = 0x20001C4C（对象表基址）
      0x0802E06C ldr.w r3,[r3,ip,lsl#2]  （ip=r0=对象索引0..7）
      0x0802E070 ldr r3,[r3,#0x2c]       （vtable 第11槽）
      0x0802E072 blx r3                  → iris 对象(=1) 即 0x08033A8E
  - 【反汇编】穷举 85 个 wrapper 调用点，按 (r0,r1) 分类：
      (obj=1, case=0x19) 仅 2 处：0x0804AF44(dir=0)、0x0804AF54(dir=1)，
      同处自检函数 0x0804AEE8；顺序 case0x21→长延时→case0x19(dir0)→长延时
      →case0x19(dir1)→长延时→case0x20。case0x22 在 0x0803C718（iris）。
  - 【实证】从真实固件代码 0x0804AF3C 起跑（r4=ST=0x20007874），hook 命中
      WRAP(1,0x19) → BLX 0x08033A8E → CASE19(0x08033B86) → HOMING(0x0803A4DE,dir=0)，
      证明链在固件内完整可达，推翻 P13"孤儿函数"结论。
结果（证伪"快速且准"）：
  - 【实证】homing 写 0x200080D8 = 14515 = 0x38B3（0x3AB3-0x200 机械近端限位），
      经 0x08037E48 打包 14B 帧 B3 38 00 ... 01 40 00 到 0x20007ECA。
      【哨兵铁证】起跑前预置 APER+0x20=12345、APER+0x2C=6789、上位目标=350，
      跑完 case0x19→homing 后三者逐字节未变（位移 0），唯一变化是 0x200080D8。
      → 不驱动光圈电机斜坡，不是"目标本来是 0"的假象。
  - 【反汇编+实证】0x0803A442 不是纯延时，是硬件到场握手：
      0x0803A480-90 自旋等 APER+0x149 由 0 变非0；0x0803A492-9E 自旋等回 0；
      再 0x14×0x3E8×4 空循环。仿真无硬件置位 → 8M 指令耗尽永久自旋。
      注入 HWACK 后帧打包完成，但目标寄存器仍不变。
unknown（严格证明的缺口，不写否定）：
  - 上游门槛已精确化（跨猎手交叉 behavior-hunter 的 PHASE6 事实）：
    case0x21 等待的 `0x0803383A` 是以 SM3(0x200083EC) 为状态号的状态机，
    state0/1/2 恒返回 -3、只有 state3 返回 0；case0x21 循环即等 state3。
    - state0 门槛：`0x08033862 bl 0x0802DFF4(1,0x15); cmp r0,#6; beq state1`；
      该 wrapper → `0x0803393E(0x15)` → case handler `0x08033A44` 直接返回
      **PHASE 字节 [0x20008577]**，必须 ==6。boot 实测 PHASE=4 → 永远卡 state0。
    - 【实证】强制 PHASE=6 后 state0 过（SM3 0→2，0x0803383A 命中 1 次），
      state2 仍卡在 `0x08039E02` 返回 -3；门槛在 0x08039EC0-0x08039EF6
      （要求 0x08039F0a(...) 结果为 0 或 -1），且含 2001-tick 窗口比较
      （0x08039E54 movw r1,#0x7d1）。强制 PHASE=6 后 30M 指令内 case0x19 段 0 次。
    → 真机缺的是 PHASE==6（厂商字符串自检产生）与 one-shot/窗口状态，
      静态镜像无法求值；SWD 需加读 0x20008577 / 0x200083F0 时间序列。
  - 上游（旧表述）：自检 0x0804AEE8 在 boot+systick 0 次调用；【实证】30M 指令 PC 直方图
    确认第一步 case0x21 卡在严格死循环 277,778 次：
    `0x08033BFA movs r0,#1; 0x08033BFC bl 0x0802DF08(obj1,method4)→0x0803383A;
     0x08033C02 cmn.w r7,#3; 0x08033C06 beq 0x08033BFA`
    即轮询等 `0x0803383A` 返回非 -3(0xFFFFFFFD)，仿真中恒为 -3 → 30M 指令内
    0 次到达 0x0804AF3C（复现 P1"自检1返回0"的统一机制）。入口条件
    `0x08033BE8 ldrb [0x20008578]==0`，进入前清 `[0x200083EC]`。
    该函数无直接 BL 调用者，以 Thumb+1 指针 0x0804AEE9 注册在 Flash 0x0804E22C，
    由 0x0802E48A（经 0x0804AE58）登记进任务槽。真机谁触发它 = unknown。
  - 硬件：APER+0x149 到位信号由电机物理到位产生，仿真无模型。
  - 机身闭环：14B 状态帧回报机身，机身是否据此下发快动作命令 = unknown。
判别：不是"成功卡"（未产出用户档位域快速动作）；是"链路定位卡"——
      把 P14 的 unknown 收敛为三个可真机判定的具体缺口。
```

---

## 关键地址速查

| 地址 | 含义 |
|---|---|
| `0x0802E046` / `0x0802E072` | iris vtable 通用 wrapper / 方法11 的 blx |
| `0x08033A8E` | iris 方法11 dispatcher（switch r1） |
| `0x08033B86` / `0x0803A4DE` | case0x19 handler / homing |
| `0x0804AF44` / `0x0804AF54` | 全固件唯一的 case0x19 调用点 |
| `0x0804AEE8` | 自检函数（含完整四步序列） |
| `0x0804E22C` | 自检函数 Thumb+1 指针 0x0804AEE9 |
| `0x0803A442` | 硬件到场握手（APER+0x149） |
| `0x200080D8` / `0x20007ECA` | 限位值 / 14B 回报帧缓冲 |

---

## 真机 100% 判定实验

1. SWD 断点（记录上电 0–5s 命中时刻）：`0x0802E072`（条件 `r3==0x08033A8E`）、
   `0x0804AEE8`、`0x0803A4DE`、`0x0803A4FE`（写 0x200080D8）、
   `0x0803383A`（vtable slot4，清 one-shot + 重算 mode）。
2. 抓开机/唤醒 0–5s 双向全流量、1ms 时间戳；找镜头 TX 的 14B 帧前两字节
   `B3 38` / `98 60`，看 body 后续是否下发写光圈目标的命令帧。
3. 同步读 RAM 时间序列：`0x20007874+0x38`、`0x200083F0`（one-shot）、
   `APER+0x149`、`APER+0x20`、`0x20002780+0x20`。若 `APER+0x20` 与 homing 同时跳变
   → 存在内部闭环；始终不变 → 确认只是状态回报。

## 与其他结果卡的关系

- 推翻 P13 §"case0x19 分发器是孤儿函数/零调用者"（静态 BL+字面量池法漏掉经寄存器传索引的 wrapper）。
- 补强 P14：把"闭环命中 0 次"解释为"仿真未跑自检流程"，并给出唯一 blx 点。
- 不影响答案 B（v5 12 字节 3.74×）。
- 与 behavior-hunter（general-purpose-3）交叉：iris vtable slot4 `0x0803383A` 清 one-shot
  `0x200083F0` 并调 `0x080399F4` 按目标字段 0/0xFFFF 写 `APER+0x10` 快/慢模式，
  补上 one-shot/模式位/homing 的顺序关系；但 boot 实测 12 槽仅 slot0 命中，
  `0x0803383A` 在 boot 与闭环均 0 次，属"静态能力"而非已复现流程。快模式仅端点
  （0/0xFFFF）生效，不构成"任意档位快"。
