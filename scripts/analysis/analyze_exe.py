import re

exe = open(r'PROJECT_ROOT/更新固件_Ver04_光圈提速\更新程序\Update_F051_24_Ver03\FirmwareUpdaterEgLens.exe', 'rb').read()
print(f"EXE size: {len(exe)} bytes")

# Extract all UTF-16LE and ASCII strings
for encoding, min_len in [('utf-16-le', 6), ('ascii', 6)]:
    print(f"\n=== {encoding} strings ===")
    try:
        if encoding == 'utf-16-le':
            # Find UTF-16LE strings
            i = 0
            while i < len(exe)-1:
                chars = []
                start = i
                while i < len(exe)-1:
                    c = exe[i] | (exe[i+1] << 8)
                    if 0x20 <= c <= 0x7E:
                        chars.append(chr(c))
                        i += 2
                    else:
                        break
                if len(chars) >= min_len:
                    s = ''.join(chars)
                    if any(k in s.lower() for k in ['version', 'ver', 'firm', 'update', 'lens', 'error', 'fail', 'complete', 'finish', 'next', 'start', 'progress', 'check', 'compare', 'reject', 'write', 'download', 'transfer', 'boot', 'safe', 'remove', 'usb']):
                        print(f'  0x{start:06X}: {s}')
                i += 2 if not chars else 0
                if not chars:
                    i += 1
        else:
            for m in re.finditer(rb'[\x20-\x7e]{8,}', exe):
                s = m.group().decode('ascii')
                if any(k in s.lower() for k in ['version', 'ver', 'firm', 'update', 'lens', 'error', 'fail', 'complete', 'finish', 'next', 'start', 'progress', 'check', 'compare', 'reject', 'write', 'download', 'transfer', 'boot', 'safe', 'remove', 'usb', '.dat', 'FirmwareData']):
                    print(f'  0x{m.start():06X}: {s}')
    except Exception as e:
        print(f"  Error: {e}")
