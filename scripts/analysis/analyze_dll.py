# -*- coding: utf-8 -*-
"""分析 FirmwareUpdaterImg.dll 字符串，找版本解析逻辑。"""
import re

def extract_strings(path, min_len=4):
    with open(path, 'rb') as f:
        data = f.read()
    strings = re.findall(rb'[\x20-\x7e]{%d,}' % min_len, data)
    strings16 = re.findall(rb'(?:[\x20-\x7e]\x00){%d,}' % min_len, data)
    result = []
    for s in strings:
        try: result.append(s.decode('ascii'))
        except: pass
    for s in strings16:
        try: result.append(s.decode('utf-16-le'))
        except: pass
    return result

dll = r"更新固件_v6.01_光圈速度\FirmwareUpdaterImg.dll"
ss = extract_strings(dll)
print(f"=== {dll} 共 {len(ss)} 个字符串 ===")
# 打印所有含关键信息的字符串
keywords = ['Firmware', 'firmware', 'Ver', 'ver', 'version', 'Version', 'DAT', 'dat', 
            'M03', 'B02', 'UFU', 'FDAT', 'UDID', 'tar', 'BIN', 'bin', 'LENS', 'model',
            'Model', 'Query', 'CheckGuard', 'CRC', 'crc', 'cmd', 'Cmd', 'CM']
seen = set()
for s in ss:
    if any(k.lower() in s.lower() for k in keywords) and s not in seen:
        print(f"  {s[:150]}")
        seen.add(s)
