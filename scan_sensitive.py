#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""敏感信息扫描（cupslens 仓 + 文章）：公司网段/门牌号/token/网桥ID/真实标识。
扫描对象含会进仓的全部文本文件。"""
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
PATTERNS = [
    (r"172\.16\.", "公司网段 172.16"),
    (r"172\.18\.", "公司网段 172.18"),
    (r"10\.92[\.\s]", "门牌号 10.92"),
    (r"172\.1[7-9]\.|172\.2\d\.|172\.3[01]\.", "Docker 默认池真实网段"),
    (r"[0-9a-f]{32}", "疑似 32hex token"),
    (r"ghp_[A-Za-z0-9]{20,}", "GitHub token"),
    (r"gitee\.com[^\s\"']*?[0-9a-f]{32}", "Gitee token 内嵌 URL"),
    (r"Appmobsf#", "公司密码串"),
    (r"Aixdr#2026", "公司密码串"),
    (r"bridge:", "Docker 网桥 ID"),
    (r"W2FF4P3KT4", "真实硬件序列号"),
    (r"HY5JW8UX18JQ", "真实硬件序列号"),
    (r"/var/folders/c3/", "本机 DARWIN_USER_DIR 指纹"),
    (r"vgwl_qkx6g7gx70gx3p01k3m0000gn", "本机 user dir 指纹"),
]

SKIP_NAMES = {"cupslens-article.html", "cupslens_cover.png", "scan_sensitive.py"}
SKIP_EXT = {".png", ".jpg", ".gif", ".mp4", ".pyc"}
hits = 0
for root, dirs, files in os.walk(HERE):
    dirs[:] = [d for d in dirs if d not in (".git", "__pycache__")]
    for fn in sorted(files):
        path = os.path.join(root, fn)
        rel = os.path.relpath(path, HERE)
        ext = os.path.splitext(fn)[1].lower()
        if ext in SKIP_EXT or fn in SKIP_NAMES:
            continue
        try:
            text = open(path, encoding="utf-8", errors="replace").read()
        except OSError:
            continue
        for i, line in enumerate(text.splitlines(), 1):
            for pat, label in PATTERNS:
                if re.search(pat, line):
                    print("HIT %-28s %s:%d  [%s] %s" % (label, rel, i, pat, line.strip()[:90]))
                    hits += 1
print("TOTAL HITS:", hits)
sys.exit(1 if hits else 0)
