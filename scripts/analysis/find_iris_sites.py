#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# Find every literal-pool occurrence of the iris motor struct 0x20008108
# and every code site that loads it -> complete set of iris control sites.
import struct
FW = r"PROJECT_ROOT/F051_24mm_固件明文镜像_STM32.bin"
data = open(FW,"rb").read()
BASE = 0x08000000

TARGETS = {
    0x20008108: "IRIS motor struct",
    0x200080d8: "FOCUS motor struct",
}

def find_literals(target):
    pat = struct.pack("<I", target)
    hits = []
    start = 0
    while True:
        i = data.find(pat, start)
        if i < 0: break
        hits.append(BASE+i)
        start = i+1
    return hits

# Thumb LDR (literal) scanner to find which instruction loads a given pool addr.
# 16-bit LDR Rt,[PC,#imm]: h1 & 0xF800 == 0x4800 ; imm=(h1&0xFF)*4 ; pool = Align(pc+4,4)+imm
# 32-bit LDR.W Rt,[PC,#imm]: h1 in (0xF8DF, 0xF85F for .W); we handle F8DF/F85F
def loads_referencing(pooladdr):
    refs = []
    n = len(data)
    i = 0
    while i + 2 <= n:
        h1 = struct.unpack_from("<H", data, i)[0]
        pc = BASE + i
        if (h1 & 0xF800) == 0x4800:
            imm = (h1 & 0x00FF) * 4
            pa = ((pc+4) & ~3) + imm
            if pa == pooladdr:
                rt = (h1>>8)&7
                refs.append((pc, "LDR R%d,[PC]" % rt))
            i += 2
        elif h1 in (0xF8DF, 0xF85F) and i+4 <= n:
            h2 = struct.unpack_from("<H", data, i+2)[0]
            # LDR.W Rt,[PC,#imm12]: Rn=1111; U bit; imm12
            if ((h2>>0)&0xF) == 0xF:  # Rn field low nibble = 1111
                rt = (h2>>12)&0xF
                U = (h2>>10)&1
                imm12 = h2 & 0x0FFF
                base = ((pc+4) & ~3)
                pa = base + imm12 if U else base - imm12
                if pa == pooladdr:
                    refs.append((pc, "LDR.W R%d,[PC,#%x]" % (rt, imm12)))
            i += 4
        else:
            i += 2
    return refs

for tgt, name in TARGETS.items():
    print("="*70)
    print("%s = 0x%08X" % (name, tgt))
    pools = find_literals(tgt)
    print("literal-pool occurrences: %s" % ", ".join("0x%08X"%p for p in pools))
    allrefs = []
    for p in pools:
        allrefs += loads_referencing(p)
    for pc, ins in sorted(set(allrefs)):
        print("   CODE 0x%08X  %s" % (pc, ins))
