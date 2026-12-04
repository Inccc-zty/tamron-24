# -*- coding: utf-8 -*-
"""分析官方工具 exe/dll 的字符串，找版本解析和 .dat 文件处理逻辑。"""
import os, re, sys

def extract_strings(path, min_len=4):
    with open(path, 'rb') as f:
        data = f.read()
    # ASCII 字符串
    strings = re.findall(rb'[\x20-\x7e]{%d,}' % min_len, data)
    # UTF-16LE 字符串
    strings16 = re.findall(rb'(?:[\x20-\x7e]\x00){%d,}' % min_len, data)
    result = []
    for s in strings:
        try:
            result.append(s.decode('ascii'))
        except:
            pass
    for s in strings16:
        try:
            result.append(s.decode('utf-16-le'))
        except:
            pass
    return result

exe = r"更新固件_v6.01_光圈速度\FirmwareUpdaterEgLens.exe"
dll = r"更新固件_v6.01_光圈速度\FirmwareUpdaterImg.dll"

print(f"=== 分析 {exe} ===")
ss = extract_strings(exe)
print(f"共 {len(ss)} 个字符串")
# 搜索关键模式
patterns = ['FirmwareData', 'B0202', 'M03', 'MOD', '\.dat', 'Ver', 'version', 'Version', 
            'VER', 'user_', 'LENS_', 'update', 'Update', 'firmware', 'Firmware']
seen = set()
for s in ss:
    for p in patterns:
        if p.lower() in s.lower() and s not in seen:
            print(f"  [{p}] {s[:120]}")
            seen.add(s)
            break

print(f"\n=== 分析 {dll} ===")
if os.path.exists(dll):
    ss2 = extract_strings(dll)
    print(f"共 {len(ss2)} 个字符串")
    seen2 = set()
    for s in ss2:
        for p in patterns:
            if p.lower() in s.lower() and s not in seen2:
                print(f"  [{p}] {s[:120]}")
                seen2.add(s)
                break
