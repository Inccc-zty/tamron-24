#!/usr/bin/env python3
# -*- coding: utf-8 -*-
import zipfile, os

EXE = r"PROJECT_ROOT/更新固件_Ver04_光圈提速\Update_F051_24_Ver04.exe"
print(f"文件大小: {os.path.getsize(EXE)}B")

try:
    z = zipfile.ZipFile(EXE, "r")
    bad = z.testzip()
    print(f"ZIP 完整性: {'OK' if bad is None else '损坏: ' + bad}")
    print(f"文件数: {len(z.infolist())}")
    # 测试读取 dat
    dat = z.read("Update_F051_24_Ver03/FirmwareData_user_AF051SF_LENS_B0202_M0301.dat")
    print(f"dat 读取: {len(dat)}B, magic={dat[:8]}")
    z.close()
except Exception as e:
    print(f"错误: {e}")

# 对比原 exe
ORIG = r"PROJECT_ROOT/更新固件_Ver04_光圈提速\Update_F051_24_Ver03.exe"
print(f"\n原 exe 大小: {os.path.getsize(ORIG)}B")
z2 = zipfile.ZipFile(ORIG, "r")
print(f"原 ZIP 文件数: {len(z2.infolist())}")
print(f"原 ZIP 完整性: {z2.testzip()}")
z2.close()
