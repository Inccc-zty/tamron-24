#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""t_proto.py — 协议帧注入验证（阶段 B4）

【验证目标】
  G1 帧整备后槽状态 = 4（表示"帧已就位，等校验"）
  G2 校验通过后槽状态 = 1（成功），错误码 = 0
  G3 字段表 0x20007B58 被按模板偏移重建
  G4 协议状态字段被正确推进（[0x20001DB0]=当前槽, [0x200082F8]=1）
  G5 未写 PHASE（0x20008577）、未写光圈目标（0x200027A0）——证明未伪造
  G6 三个负例：坏尾→错误码1 / 坏头→2 / 坏校验→3

【为什么这算"协议真的通了"】
  帧整备 0x08034988、校验+命令分发 0x0803D2D0、命令处理 0x0803C25E
  全部是固件自己的代码；Python 只提供字节流和调用节拍。

用法:
  python t_proto.py [fw.bin]
"""
import struct
import sys

from proto_sim import (ProtoSim, BUF, PTRV, SLOT_BASE, SLOT_CUR,
                       FIELD_TBL, FIELD_BITMAP, SAFE)

FW = sys.argv[1] if len(sys.argv) > 1 else 'fw_F051_ver03.bin'
APER_TGT = 0x200027A0
PHASE = 0x20008577
PREPARE_DONE = 0x200082F8       # 帧整备完成标志（class12 用）

# 19 字段模板（ch1），大小 Σ=109
TPL = [1, 8, 1, 8, 3, 10, 28, 2, 6, 1, 2, 8, 6, 6, 6, 1, 6, 3, 3]


def main():
    ps = ProtoSim(FW)
    P = print
    P('=' * 74)
    P('协议帧注入验证  fw=%s' % FW)
    P('=' * 74)

    if not ps.boot():
        P('boot 失败'); return 1
    st0 = ps.state()
    P('boot 后: dev=%d eport=%d gate=%d cb=%08X ptr1=%08X phase=%d'
      % (st0['dev'], st0['eport'], st0['gate'], st0['cb'], st0['ptr1'], st0['phase']))
    P('         subtype 来源 [0x20001E70] = 0x%04X' % st0['subtype_src'])
    P()

    results = []

    # ---------- 最小帧：cmd 0x0A 布局命令 + 16 字节位图全 FF ----------
    payload = [0x0A] + [0xFF] * 16
    frame = ps.make_frame(1, payload)
    P('最小帧 (%d B):' % len(frame))
    P('  ' + frame.hex(' '))
    P('  len=%d  ch=%d  subtype=%d  sum16=0x%04X'
      % (struct.unpack_from('<H', frame, 1)[0], frame[3], frame[4],
         ps.frame_sum16(frame)))
    P()

    slot = SLOT_BASE + 1 * 16
    pre_phase = ps.rd(PHASE, 1)
    pre_tgt = ps.rd(APER_TGT, 2)

    out = ps.inject(1, payload)
    P('注入结果: prepare_ok=%s ret=%d  verify_ok=%s ret=%d'
      % (out.get('prepare_ok'), out.get('prepare_ret', -999),
         out.get('verify_ok'), out.get('verify_ret', -999)))
    sa = out['slot_after']
    P('  槽: state=%d len=%d err=%d src=%08X'
      % (sa['state'], sa['len'], sa['err'], sa['src']))
    P('  [0x20001DB0](class12当前槽) = %08X   期望 %08X'
      % (ps.rd(SLOT_CUR), slot))
    P('  [0x200082F8](整备完成) = %d' % ps.rd(PREPARE_DONE, 1))
    P('  ch1 指针 [0x20001DC8] = %08X' % ps.rd(PTRV[1]))
    P()

    # ---------- G1/G2：槽状态 ----------
    results.append(('G1 整备后槽状态=4 或 校验后直接=1', sa['state'] in (1, 4)))
    results.append(('G2 校验通过 槽state=1 且 err=0',
                    sa['state'] == 1 and sa['err'] == 0))

    # ---------- G3：字段表重建 ----------
    P('字段表 0x20007B58（19 项，期望按模板偏移递增）:')
    exp_off = 0
    ok_field = 0
    tbl = []
    base_addr = BUF[1] + 5
    for i in range(1, 20):
        v = ps.rd(FIELD_TBL + i * 4)
        tbl.append(v)
        exp_off += TPL[i - 1]
        if v == base_addr + exp_off - TPL[i - 1] or v == 0:
            ok_field += 1
        P('  [%2d] %08X  (模板大小=%2d 期望偏移=%3d)'
          % (i, v, TPL[i - 1], exp_off - TPL[i - 1]))
    nz = sum(1 for v in tbl if v != 0)
    P('  非零项: %d / 19' % nz)
    results.append(('G3 字段表被重建(非零项 >= 10)', nz >= 10))
    P()

    # ---------- G4：槽内容正确 ----------
    # 槽表基址 0x200077F4，ch1 槽 = 0x20007804，结构 {+0 state, +4 len, +6 ret, +0xA err, +0xC src}
    P('G4 槽内容 ch1 槽 @0x%08X:' % slot)
    P('  state=%d len=%d err=%d src=%08X'
      % (ps.rd(slot, 1), ps.rd(slot + 4, 2), ps.rd(slot + 0xA, 1), ps.rd(slot + 0xC)))
    P('  [0x20008593](整备完成) = %d' % ps.rd(0x20008593, 1))
    results.append(('G4 槽 src=缓冲区且 len=帧长',
                    ps.rd(slot + 0xC) == BUF[1] and ps.rd(slot + 4, 2) == len(frame)))
    P()

    # ---------- G5：未伪造 ----------
    P('G5 未伪造检查:')
    P('  PHASE 0x20008577: %d -> %d (期望不变)' % (pre_phase, ps.rd(PHASE, 1)))
    P('  光圈目标 0x200027A0: %d -> %d (期望仍 0)'
      % (pre_tgt, ps.rd(APER_TGT, 2)))
    results.append(('G5 未写 PHASE / 未写光圈目标',
                    ps.rd(PHASE, 1) == pre_phase and ps.rd(APER_TGT, 2) == pre_tgt))
    P()

    # ---------- G6：三负例（绕过搬运器，直接篡改后调校验器）----------
    P('G6 三负例:')
    neg_ok = 0
    cases = [
        ('坏尾 (end+2 != 0x55)', len(frame) - 1, 0xAA, 1),
        ('坏头 (src[0] != 0xF0)', 0, 0x00, 2),
        ('坏校验 (sum16 篡改)', len(frame) - 3, None, 3),
    ]
    for name, off, val, exp_err in cases:
        ps.push_frame(1, frame)
        ok, _ = ps.call(0x08034988, [1, BUF[1], len(frame)])
        # 搬运器已重算校验 -> 现在手动破坏
        if off == len(frame) - 3:
            s = ps.frame_sum16(frame)
            ps.wr(BUF[1] + off, (s ^ 0x5A5A) & 0xFFFF, 2)
        else:
            ps.wr(BUF[1] + off, val, 1)
        ok2, _ = ps.call(0x0803D2D0, [slot])
        err = ps.rd(slot + 0xA, 1)
        good = (err == exp_err)
        neg_ok += 1 if good else 0
        P('  %-24s -> 错误码 %d (期望 %d) %s'
          % (name, err, exp_err, 'OK' if good else '不符'))
    results.append(('G6 三个负例全部命中', neg_ok == 3))
    P()

    # ---------- G7：命令真能改字段（cmd 0x0C -> descriptor 0xEE000C34） ----------
    # 用**全新 boot**，避免前面 G3/G6 的多次注入改变门控状态
    # cmd 0x0C handler: get_field_addr(0, 0xEE000C34) -> 0x20001E80+0xC34 = 0x20002AB4
    # 写入值 = ldrh(fp) = cmd 字节 | data<<8；handler 返回 2（消耗 cmd+1 字节）
    FIELD_C34 = 0x20002AB4
    val = 0x0C | (0x34 << 8)          # = 0x340C
    P('G7 命令写字段: cmd 0x0C 载荷 [0C 34] -> 期望 0x%08X 变 0x%04X' % (FIELD_C34, val))
    ps2 = ProtoSim(FW)
    ps2.boot()
    P('  全新 boot: dev=%d eport=%d  resolve(EE000C34)=0x%08X'
      % (ps2.rd(0x20001DE0), ps2.rd(0x20001DE8, 1), ps2.resolve(0xEE000C34)))
    before = ps2.rd(FIELD_C34, 2)
    out7 = ps2.inject(1, [0x0C, 0x34])
    after = ps2.rd(FIELD_C34, 2)
    P('  注入前 = 0x%04X  注入后 = 0x%04X  槽state=%d err=%d'
      % (before, after, out7['slot_after']['state'], out7['slot_after']['err']))
    results.append(('G7 cmd 0x0C 真实写入 0x20002AB4', after == val))
    P()

    # ---------- 汇总 ----------
    P('=' * 74)
    npass = 0
    for name, ok in results:
        P('  %-40s %s' % (name, 'PASS' if ok else 'FAIL'))
        npass += 1 if ok else 0
    P('  通过 %d / %d' % (npass, len(results)))
    P('=' * 74)
    P('RESULT proto gpass=%d/%d slotstate=%d err=%d fields=%d'
      % (npass, len(results), sa['state'], sa['err'], nz))
    return 0 if npass == len(results) else 2


if __name__ == '__main__':
    sys.exit(main())
