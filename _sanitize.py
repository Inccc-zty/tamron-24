#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""一次性脱敏工具：把发布目录里的本地路径/环境/设备号替换成占位符。

不上传本脚本本身（放仓库外运行即可）；脱敏规则：
  PROJECT_ROOT/...  PROJECT_ROOT/...  -> PROJECT_ROOT/...
  <USER_HOME>/...  <PYTHON_ENV>    -> <PYTHON_ENV>/...
  USB\\VID_xxxx&PID_xxxx\\<serial> -> <USB_DEVICE_PATH>
  含厂商密钥派生的脚本 -> 直接删除（另有 md 说明方法论）
"""
import os
import re

ROOT = os.path.dirname(os.path.abspath(__file__))

# 整文件删除的名单（含厂商密钥/凭据/个人信息）
DROP_FILES = {
    '腾龙固件双通道解密脚本.py',
    'keys_pool.py', 'gen1_keystream_recover.py', 'crack.py',
    'duo_loop.py',
}

# 只替换文本内容，跳过二进制
TEXT_EXT = {'.py', '.md', '.txt', '.log', '.r2', '.asm', '.yaml', '.json'}

RULES = [
    # Git Bash 风格绝对路径 PROJECT_ROOT/ -> PROJECT_ROOT
    (re.compile(r'[/\\][a-zA-Z][/\\]摄影器材研究[/\\]腾龙24[/\\]?'), 'PROJECT_ROOT/'),
    # Windows 绝对路径（E 盘旧路径 / D 盘现路径）-> PROJECT_ROOT
    (re.compile(r'[EeDd]:[/\\]摄影器材研究[/\\]腾龙24[/\\]?'), 'PROJECT_ROOT/'),
    (re.compile(r'[EeDd]:\\摄影器材研究\\腾龙24\\?'), 'PROJECT_ROOT/'),
    # 用户目录里的 Python 环境
    (re.compile(r'C:[/\\]Users[/\\](?:Administrator|1)[/\\]\.workbuddy[/\\][^\s\'"\)\]]+'), '<PYTHON_ENV>'),
    (re.compile(r'C:[/\\]Users[/\\](?:Administrator|1)[/\\]'), '<USER_HOME>/'),
    # D 盘工具路径
    (re.compile(r'[Dd]:[/\\]软件[/\\]WorkBuddy[/\\][^\s\'"\)\]]+'), '<WORKBUDDY_HOME>'),
    # USB 设备实例路径（含序列号）
    (re.compile(r'USB[/\\]VID_[0-9A-Fa-f]{4}&PID_[0-9A-Fa-f]{4}[/\\][0-9A-Za-z]+'), '<USB_DEVICE_PATH>'),
    # API Key 占位符（不留真值）
    (re.compile(r'sk-[A-Za-z0-9_\-]{8,}'), '<API_KEY>'),
]

stats = {'files': 0, 'changed': 0, 'dropped': 0}

for dirpath, dirnames, filenames in os.walk(ROOT):
    for fn in filenames:
        fp = os.path.join(dirpath, fn)
        if fn in DROP_FILES:
            os.remove(fp)
            stats['dropped'] += 1
            print('DROP  %s' % os.path.relpath(fp, ROOT))
            continue
        if os.path.splitext(fn)[1].lower() not in TEXT_EXT:
            continue
        try:
            with open(fp, 'r', encoding='utf-8') as f:
                s = f.read()
        except (UnicodeDecodeError, OSError):
            continue
        stats['files'] += 1
        orig = s
        for pat, rep in RULES:
            s = pat.sub(rep, s)
        if s != orig:
            with open(fp, 'w', encoding='utf-8', newline='\n') as f:
                f.write(s)
            stats['changed'] += 1

print('\n=== 脱敏完成 ===')
print('扫描 %d 个文本文件，修改 %d 个，删除 %d 个敏感脚本' %
      (stats['files'], stats['changed'], stats['dropped']))
