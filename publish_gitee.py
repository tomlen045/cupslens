#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""cupslens Gitee 发布：建仓 → push → PATCH 置公开 → 匿名读回。
家规口径：token 从工作区文件读（不回显）；push URL 必须带用户名段；
先 push 再 PATCH 公开（空仓不能置公开）；PATCH 必须带 name 字段；form urlencode。"""
import json
import os
import subprocess
import sys
import urllib.parse
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = "cupslens"
TOKEN_FILE = os.environ.get("CL_TOKEN_FILE", os.path.expanduser(
    "~/.hermes/cache/scratch/gitee_tokens.txt"))

token = open(TOKEN_FILE).read().strip()
if not token:
    print("NO TOKEN")
    sys.exit(1)


def gitee_api(path, data=None, method="GET"):
    url = "https://gitee.com/api/v5" + path
    if data is None:
        data = {}
    data["access_token"] = token
    body = urllib.parse.urlencode(data).encode()
    req = urllib.request.Request(url, data=body if method != "GET" else None, method=method)
    try:
        r = urllib.request.urlopen(req, timeout=30)
        return r.status, r.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()[:300]
    except Exception as e:
        return 0, str(e)[:200]


code, body = gitee_api("/user/repos", {
    "name": REPO,
    "description": "macOS CUPS forensics lens: queue/spool/logs archaeology, cupsd.conf factory-default diff, 631 exposure check, zero deps, read-only",
    "has_issues": "true", "auto_init": "false", "private": "false",
}, method="POST")
print("create repo:", code, body[:160])
if code not in (200, 201):
    print("CREATE FAILED, abort")
    sys.exit(1)

user = json.loads(gitee_api("/user")[1])
owner = user.get("login") or user.get("username")
print("owner:", owner)

push_url = "https://%s:%s@gitee.com/%s/%s.git" % (owner, token, owner, REPO)
env = dict(os.environ, GIT_TERMINAL_PROMPT="0")
r = subprocess.run(["git", "remote", "add", "origin", push_url],
                   cwd=HERE, capture_output=True, text=True, env=env)
if r.returncode != 0:
    subprocess.run(["git", "remote", "set-url", "origin", push_url],
                   cwd=HERE, capture_output=True, text=True, env=env)
r = subprocess.run(["git", "push", "-u", "origin", "master"],
                   cwd=HERE, capture_output=True, text=True, env=env)
print("push master:", r.returncode, (r.stderr or r.stdout).strip()[-200:])
if r.returncode != 0:
    r = subprocess.run(["git", "push", "-u", "origin", "main"],
                       cwd=HERE, capture_output=True, text=True, env=env)
    print("push main:", r.returncode, (r.stderr or r.stdout).strip()[-200:])
    if r.returncode != 0:
        sys.exit(1)

# PATCH 置公开（必须带 name; 超时幂等重试）
for attempt in (1, 2):
    try:
        code, body = gitee_api("/repos/%s/%s" % (owner, REPO),
                               {"name": REPO, "private": "false"}, method="PATCH")
        print("patch public (attempt %d):" % attempt, code, body[:120])
        if code == 200:
            break
    except Exception as e:
        print("patch timeout (attempt %d):" % attempt, str(e)[:120])

code, body = gitee_api("/repos/%s/%s" % (owner, REPO))
d = json.loads(body)
print("verify private =", d.get("private"))

# 匿名读回
r = urllib.request.urlopen("https://gitee.com/%s/%s" % (owner, REPO), timeout=30)
print("web readback:", r.status)
r = urllib.request.urlopen("https://gitee.com/%s/%s/raw/master/README.md" % (owner, REPO), timeout=30)
print("raw readback:", r.status, len(r.read()), "bytes")
print("GITEE DONE")
