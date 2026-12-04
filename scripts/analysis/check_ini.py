#!/usr/bin/env python3
# -*- coding: utf-8 -*-
import zipfile
z = zipfile.ZipFile(r"PROJECT_ROOT/更新固件_Ver04_光圈提速\Update_F051_24_Ver04.exe", "r")
for name in ["Update_F051_24_Ver03/ModelName.ini",
             "Update_F051_24_Ver03/ProductList.ini"]:
    print(f"=== {name} ===")
    print(z.read(name).decode("utf-8", errors="replace"))
    print()
z.close()
