#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""cupslens — macOS 打印任务考古镜 (CUPS forensics lens).

零依赖 / 只读 / 单文件。回答一个问题：这台 Mac 的打印后台，到底干过什么、
留下了什么、还会留下什么。

子命令:
  queue    打印队列: 目的地/默认打印机/活动任务/已完成任务 (lpstat)
  spool    /var/spool/cups 任务卷宗目录考古 (d/c/x 条目分类, 无权限时给 sudo 口令)
  logs     /var/log/cups 审计纸盘点 (error/access/page log + 体积分档)
  conf     cupsd.conf 关键指令核对 (PreserveJobHistory/Files, MaxJobs, MaxLogSize...)
  net      cupsd 进程 / 631 端口 / 版本指纹 / Web UI 暴露面
  browser  PrintCenter/浏览器侧最近打印记录痕迹
  report   全量体检报告 (裁决表 + 退出码: 0干净 / 2需处置 / 1探测异常)
  selftest 离线不变量自测 (合成数据, 不碰真机)
  demo     阈值逻辑偏态演示 (体积分档/裁决门限)

不变量:
  I1 cupsd 活着 ≠ 有打印机: "活着但空" 是一等状态, 不是错误
  I2 空日志目录 + 活着的守护进程 = "历史冷", 与 "坏了" 必须两种裁决
  I3 读不到 ≠ 不存在: 目录缺失与权限拒绝分别裁决
  I4 lpstat 输出 zh/en 双语解析, 且无目的地行有兜底判定
  I5 裁决带稳定编号 C-xx; 退出码 0/2/1 语义固定
  I6 全部 subprocess 用固定 argv 列表, 永不 sudo, 永不 shell=True
  I7 路径全部走 os.path, 任何目录缺失/拒绝都不抛异常
"""

import json
import os
import re
import subprocess
import sys

VERSION = "0.1.0"
SPOOL_DIR = "/var/spool/cups"
LOG_DIR = "/var/log/cups"
CONF_PATH = "/etc/cups/cupsd.conf"
PPD_DIR = "/etc/cups/ppd"
LOG_WARN_BYTES = 1024 * 1024        # 1 MiB: 日志分档警戒线
LOG_BIG_BYTES = 10 * 1024 * 1024    # 10 MiB: 审计纸成堆线

# cupsd.conf 文档口径的内建默认 (CUPS 2.x man cupsd.conf)
CONF_DEFAULTS = {
    "PreserveJobHistory": "Yes",      # 任务历史默认永久保留(直到 MaxJobs 挤出)
    "PreserveJobFiles": "NotPreserved",  # 任务文件默认不保留
    "MaxJobs": "500",
    "MaxLogSize": "1048576",          # 1 MiB, 超过自动轮转 -> 深史天然被截断
    "LogLevel": "warn",
}


def run_argv(argv, timeout=15):
    """固定 argv 列表执行, 永不 shell。失败返回 (rc, out, err)。"""
    try:
        r = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
        return r.returncode, r.stdout or "", r.stderr or ""
    except (OSError, subprocess.TimeoutExpired) as e:
        return 127, "", str(e)


def classify_dir(path):
    """I3: 返回 'ok' / 'empty' / 'missing' / 'denied' / 'other'。"""
    if not os.path.exists(path):
        return "missing"
    if not os.path.isdir(path):
        return "other"
    try:
        entries = os.listdir(path)
    except PermissionError:
        return "denied"
    except OSError:
        return "other"
    return "ok" if entries else "empty"


# ---------------- queue ----------------

EMPTY_DEST_PATTERNS = [
    "未添加目的位置", "no destinations added", "没有已添加的目的地",
    "no default destination", "未设置默认目的地", "no system default destination",
]


def parse_lpstat_queue(lp_p_out, lpstat_err, lp_d_out, active_out, done_out):
    """I4: 双语解析。返回 dict。"""
    printers = []
    for line in lp_p_out.splitlines():
        line = line.strip()
        m = re.match(r"^(?:printer|打印机)\s+(\S+)\s+(.*)$", line)
        if m:
            printers.append({"name": m.group(1), "state": m.group(2).strip()})
    lowered_err = (lpstat_err or "").strip().lower()
    no_dest = bool(printers) is False and (
        any(p in (lpstat_err or "") for p in EMPTY_DEST_PATTERNS)
        or any(p in lowered_err for p in ["no destinations", "no default"])
        or (lp_p_out.strip() == "" and lpstat_err.strip() != "")
        or (lp_p_out.strip() == "" and lp_d_out.strip() == "")
    )
    default = ""
    m = re.search(r"^(?:system default destination|系统默认目的地)\s*[:：]\s*(\S+)",
                  lp_d_out, re.M)
    if m:
        default = m.group(1)
    return {
        "printers": printers,
        "default": default,
        "no_dest_text": no_dest,
        "active_jobs": count_jobs(active_out),
        "done_jobs": count_jobs(done_out),
        "active_raw": active_out.strip(),
        "done_raw": done_out.strip(),
    }


def count_jobs(lpstat_o_out):
    n = 0
    for line in lpstat_o_out.splitlines():
        if re.match(r"^[\w\-.]+-\d+\s", line.strip()) or re.match(r"^[\w\-.]+-\d+$", line.strip()):
            n += 1
    return n


def probe_queue():
    rc1, out_p, err = run_argv(["lpstat", "-p"])
    _, out_d, _ = run_argv(["lpstat", "-d"])
    _, out_a, _ = run_argv(["lpstat", "-o"])
    _, out_done, _ = run_argv(["lpstat", "-W", "completed", "-o"])
    return parse_lpstat_queue(out_p, err, out_d, out_a, out_done)


# ---------------- spool ----------------

SPOOL_KIND = {"d": "job-data", "c": "control", "x": "request"}


def classify_spool_entry(name):
    m = re.match(r"^([dcx])(\d{5})(?:-(\d+))?$", name)
    if m:
        seq = int(m.group(3)) if m.group(3) else None
        sys = (m.group(1) == "d" and seq is None)
        return {"kind": ("job-dir-sys" if sys else SPOOL_KIND[m.group(1)]),
                "job": int(m.group(2)), "seq": seq, "sys": sys}
    return {"kind": "other", "job": None, "seq": None, "sys": False}


def probe_spool():
    state = classify_dir(SPOOL_DIR)
    res = {"path": SPOOL_DIR, "state": state, "entries": [], "counts": {},
           "sudo_hint": "sudo ls -la /var/spool/cups"}
    if state != "ok":
        return res
    try:
        names = sorted(os.listdir(SPOOL_DIR))
    except OSError:
        res["state"] = "denied"
        return res
    for name in names:
        info = classify_spool_entry(name)
        full = os.path.join(SPOOL_DIR, name)
        try:
            info["size"] = os.path.getsize(full) if os.path.isfile(full) else None
        except OSError:
            info["size"] = None
        info["name"] = name
        res["entries"].append(info)
    for e in res["entries"]:
        res["counts"][e["kind"]] = res["counts"].get(e["kind"], 0) + 1
    return res


# ---------------- logs ----------------

def size_bucket(n):
    """偏态数据用分档而不是均值: 0 / tiny(<64K) / mid(<1M) / warn(<10M) / big。"""
    if n <= 0:
        return "zero"
    if n < 64 * 1024:
        return "tiny"
    if n < LOG_WARN_BYTES:
        return "mid"
    if n < LOG_BIG_BYTES:
        return "warn"
    return "big"


def probe_logs():
    state = classify_dir(LOG_DIR)
    res = {"path": LOG_DIR, "state": state, "files": [], "total": 0}
    if state != "ok":
        return res
    try:
        names = sorted(os.listdir(LOG_DIR))
    except OSError:
        res["state"] = "denied"
        return res
    for name in names:
        full = os.path.join(LOG_DIR, name)
        try:
            n = os.path.getsize(full)
        except OSError:
            n = -1
        if n < 0:
            continue
        res["files"].append({"name": name, "size": n, "bucket": size_bucket(n)})
        res["total"] += n
    return res


# ---------------- conf ----------------

def parse_conf(text):
    """收集全部顶级指令 {key: value}。<Limit>/<Location>/<Policy> 块内缩进行跳过;
    # 注释跳过; 空行跳过。CONF_DEFAULTS 只用于 notable 生效值表, 不限制本函数收集范围。"""
    found = {}
    for line in text.splitlines():
        if line[:1] in (" ", "\t"):
            continue  # 段内子指令
        s = line.strip()
        if not s or s.startswith("#") or s.startswith("<"):
            continue  # 注释与 <Limit>/<Location>/<Policy> 块标签
        parts = s.split(None, 1)
        found[parts[0]] = parts[1].strip() if len(parts) > 1 else ""
    return found


SECURITY_KEYS = {"Port", "Listen", "WebInterface", "PreserveJobHistory",
                 "PreserveJobFiles", "MaxJobs", "DefaultAuthType"}


def probe_conf(conf_path=CONF_PATH, ppd_dir=PPD_DIR):
    res = {"path": conf_path, "state": "missing", "directives": {},
           "notable": [], "diff": [], "sudo_hint": "sudo cat /etc/cups/cupsd.conf"}
    if not os.path.exists(conf_path):
        return res
    if not os.path.isfile(conf_path):
        res["state"] = "other"
        return res
    try:
        with open(conf_path, "r", errors="replace") as f:
            text = f.read()
    except PermissionError:
        res["state"] = "denied"
        return res
    except OSError:
        res["state"] = "other"
        return res
    res["state"] = "ok"
    res["directives"] = parse_conf(text)
    for key, default in CONF_DEFAULTS.items():
        eff = res["directives"].get(key, default)
        res["notable"].append({"key": key, "configured": res["directives"].get(key),
                               "effective": eff, "default": default,
                               "is_default": key not in res["directives"]})
    # 配置差异考古: 与出厂默认逐行对 (CUPS 自带 cupsd.conf.default)
    default_path = conf_path + ".default"
    if os.path.isfile(default_path):
        try:
            with open(default_path, "r", errors="replace") as f:
                base = parse_conf(f.read())
            cur = res["directives"]
            for k in sorted(set(cur) | set(base)):
                if k not in base:
                    res["diff"].append("added %s %s" % (k, cur[k]))
                elif k not in cur:
                    res["diff"].append("removed %s (默认 %s)" % (k, base[k]))
                elif cur[k] != base[k]:
                    res["diff"].append("changed %s: %s -> %s" % (k, base[k], cur[k]))
        except OSError:
            pass
    ppd = classify_dir(ppd_dir)
    res["ppd_state"] = ppd
    res["ppd_hint"] = "sudo ls -la /etc/cups/ppd"
    return res


# ---------------- net ----------------

def probe_net():
    res = {}
    rc, out, _ = run_argv(["ps", "aux"])
    cupsd = [l for l in out.splitlines() if "cupsd" in l and "grep" not in l]
    res["cupsd_procs"] = len(cupsd)
    res["launchd_mode"] = any("-l" in l.split() or " -l " in l for l in cupsd)
    rc, out, _ = run_argv(["lsof", "-iTCP:631", "-sTCP:LISTEN"])
    res["port631_listeners"] = max(0, len(out.strip().splitlines()) - 1)
    rc, out, err = run_argv(["cups-config", "--version"])
    res["version"] = out.strip() if rc == 0 else ""
    return res


# ---------------- browser ----------------

def probe_browser(home=None):
    home = home or os.path.expanduser("~")
    res = {"candidates": []}
    cand = [
        ("PrintCenter recent", os.path.join(
            home, "Library", "Application Support", "PrintCenter", "recentPrinters.plist")),
        ("PrintCenter prefs", os.path.join(
            home, "Library", "Preferences", "com.apple.print.PrintCenter.plist")),
        ("PrintPrefs", os.path.join(
            home, "Library", "Preferences", "com.apple.print.PrintPrefs.plist")),
    ]
    for label, p in cand:
        st = classify_dir(p)
        if st == "other":
            st = "ok-file"
        res["candidates"].append({"label": label, "path": p, "state": st,
                                  "size": os.path.getsize(p) if st == "ok-file" else None})
    return res


# ---------------- verdicts ----------------

def build_verdicts(q, sp, lg, cf, nt, br):
    """I5: 稳定编号裁决表。返回 (list, exit_code)。"""
    v = []
    if nt["cupsd_procs"] > 0:
        v.append(("C-01", "INFO", "打印后台活着: cupsd 进程 %d 个%s" % (
            nt["cupsd_procs"], " (launchd 按需模式)" if nt["launchd_mode"] else "")))
    else:
        v.append(("C-01", "WARN", "cupsd 进程未发现 (可能未运行或 ps 权限不足)"))
    if nt["version"]:
        v.append(("C-02", "INFO", "CUPS 版本指纹: %s" % nt["version"]))
    if q["no_dest_text"] or not q["printers"]:
        v.append(("C-03", "INFO", "本机没有配置任何打印机 — 队列是空壳, 后台在空转待命"))
    else:
        names = ", ".join(p["name"] for p in q["printers"])
        v.append(("C-03", "INFO", "已配置打印机 %d 台: %s (默认: %s)" % (
            len(q["printers"]), names, q["default"] or "未设")))
    if q["active_jobs"] == 0 and q["done_jobs"] == 0:
        v.append(("C-04", "INFO", "调度器层面零任务: 活动与已完成队列均为空"))
    else:
        v.append(("C-04", "ACT", "调度器有任务痕迹: 活动 %d / 已完成 %d" % (
            q["active_jobs"], q["done_jobs"])))
    if lg["state"] == "missing":
        v.append(("C-05", "ACT", "审计纸整卷不存在: %s 目录缺失" % LOG_DIR))
    elif lg["state"] in ("empty",):
        if nt["cupsd_procs"] > 0:
            v.append(("C-05", "NOTICE", "审计纸是空白的: cupsd 活着, 但 %s 一个日志文件都没有 — 要么从未记录, 要么已被清空" % LOG_DIR))
        else:
            v.append(("C-05", "INFO", "日志目录为空且守护进程未运行"))
    elif lg["state"] == "denied":
        v.append(("C-05", "NOTICE", "审计纸存在但锁在保险柜: %s 需 root 才能翻 (sudo ls -la %s)" % (LOG_DIR, LOG_DIR)))
    else:
        big = [f for f in lg["files"] if f["bucket"] in ("warn", "big")]
        if big:
            v.append(("C-05", "ACT", "审计纸已成堆: %d 个日志文件超过 1MiB (合计 %s)" % (
                len(big), human(lg["total"]))))
        else:
            v.append(("C-05", "INFO", "日志目录有货但很薄: %d 个文件合计 %s" % (
                len(lg["files"]), human(lg["total"]))))
    if sp["state"] == "ok":
        left = sp["counts"].get("job-data", 0) + sp["counts"].get("job-dir-sys", 0)
        if left:
            v.append(("C-06", "ACT", "任务卷宗有残留: spool 里 %d 份任务数据 (d 条目=打印内容本身)" % left))
        else:
            v.append(("C-06", "INFO", "spool 可读且无任务数据残留"))
    elif sp["state"] == "denied":
        v.append(("C-06", "NOTICE", "spool 目录存在但需要 root 才能翻 — 任务数据以 d00041-001 类卷宗存放 (%s)" % sp["sudo_hint"]))
    elif sp["state"] == "missing":
        v.append(("C-06", "INFO", "spool 目录不存在 (打印子系统从未建卷)"))
    if cf["state"] == "ok":
        hist = next((n for n in cf["notable"] if n["key"] == "PreserveJobHistory"), None)
        if hist and not hist["is_default"] and hist["effective"].lower() in ("no", "false", "0"):
            v.append(("C-07", "INFO", "PreserveJobHistory=No: 历史即焚已显式配置"))
        elif hist and hist["is_default"]:
            v.append(("C-07", "NOTICE", "cupsd.conf 未写 PreserveJobHistory → 走内建默认 Yes: 只要打过印, 历史默认留下"))
        else:
            v.append(("C-07", "INFO", "PreserveJobHistory=%s (显式配置)" % hist["effective"]))
        mx = next((n for n in cf["notable"] if n["key"] == "MaxLogSize"), None)
        if mx and mx["is_default"]:
            v.append(("C-08", "NOTICE", "MaxLogSize 走默认 1MiB: 日志超限自动轮转, 深度历史天然被截断 — 翻旧账要趁早"))
        elif mx:
            v.append(("C-08", "INFO", "MaxLogSize=%s (显式配置)" % mx["effective"]))
        if cf.get("diff"):
            sec_hits = [d for d in cf["diff"] if any(k in d for k in SECURITY_KEYS)]
            v.append(("C-12", "ACT" if sec_hits else "INFO",
                      "cupsd.conf 与出厂默认有 %d 处差异%s: %s" % (
                          len(cf["diff"]),
                          "(含安全相关指令!)" if sec_hits else "",
                          "; ".join(cf["diff"][:6]) + ("…" if len(cf["diff"]) > 6 else ""))))
        else:
            v.append(("C-12", "INFO", "cupsd.conf 与出厂默认逐项一致 (没人动过配置)"))
    elif cf["state"] == "denied":
        v.append(("C-09", "NOTICE", "cupsd.conf 需 root 读取 (%s)" % cf["sudo_hint"]))
    else:
        v.append(("C-09", "WARN", "cupsd.conf 未找到 (%s)" % cf["path"]))
    if nt["port631_listeners"] > 0:
        v.append(("C-10", "ACT", "631 端口有监听: CUPS Web 管理界面暴露在本机 (浏览器访问 http://localhost:631 可翻全部历史)"))
    else:
        v.append(("C-10", "INFO", "631 端口无监听: Web 管理界面未开放, 远程翻历史的门是关的"))
    hits = [c for c in br["candidates"] if c["state"] == "ok-file"]
    if hits:
        v.append(("C-11", "NOTICE", "浏览器侧打印痕迹 %d 处: %s" % (
            len(hits), ", ".join(c["label"] for c in hits))))
    else:
        v.append(("C-11", "INFO", "浏览器侧未发现打印记录痕迹 (或未翻到)"))
    needs = any(s in ("ACT",) for _, s, _ in v)
    return v, (2 if needs else 0)


def human(n):
    for unit in ("B", "KiB", "MiB", "GiB"):
        if n < 1024 or unit == "GiB":
            return "%.1f%s" % (n, unit) if unit != "B" else "%dB" % n
        n /= 1024.0
    return "%dGiB" % n


# ---------------- report / cli ----------------

def full_report(json_out=False):
    q = probe_queue()
    sp = probe_spool()
    lg = probe_logs()
    cf = probe_conf()
    nt = probe_net()
    br = probe_browser()
    v, code = build_verdicts(q, sp, lg, cf, nt, br)
    if json_out:
        print(json.dumps({"version": VERSION, "queue": q, "spool": sp, "logs": lg,
                          "conf": cf, "net": nt, "browser": br,
                          "verdicts": [{"id": a, "sev": b, "msg": c} for a, b, c in v],
                          "exit": code}, ensure_ascii=False, indent=1))
        return code
    print("cupslens v%s — macOS 打印任务考古镜" % VERSION)
    print("=" * 56)
    print("[queue] 打印机 %d 台 / 默认:%s / 活动任务 %d / 已完成 %d" % (
        len(q["printers"]), q["default"] or "-", q["active_jobs"], q["done_jobs"]))
    print("[spool] %s -> %s / 卷宗 %s" % (SPOOL_DIR, sp["state"],
          sp["counts"] if sp["counts"] else "无"))
    print("[logs ] %s -> %s / %d 个文件 / 合计 %s" % (LOG_DIR, lg["state"],
          len(lg["files"]), human(lg["total"]) if lg["files"] else "0B"))
    print("[conf ] %s -> %s / 已配置指令 %s" % (CONF_PATH, cf["state"],
          ",".join(cf["directives"]) if cf["directives"] else "无(走内建默认)"))
    print("[net  ] cupsd x%d / 631监听 %d / CUPS %s" % (
        nt["cupsd_procs"], nt["port631_listeners"], nt["version"] or "?"))
    print("-" * 56)
    for vid, sev, msg in v:
        print("%s [%-6s] %s" % (vid, sev, msg))
    print("-" * 56)
    print("退出码: %d (%s)" % (code, {0: "后台干净", 2: "有痕迹需处置", 1: "探测异常"}.get(code, "?")))
    return code


def demo():
    """偏态演示: 99 份小日志 + 1 份大日志, 分档与裁决门限必须抓到那条大的。"""
    sizes = [812] * 89 + [4200] * 10 + [13 * 1024 * 1024]
    buckets = {}
    for n in sizes:
        buckets[size_bucket(n)] = buckets.get(size_bucket(n), 0) + 1
    print("偏态演示: 100 份日志 (89 份 ~0.8KiB / 10 份 ~4KiB / 1 份 13MiB)")
    print("分档结果:", buckets)
    big = buckets.get("big", 0)
    print("裁决: big 档命中 %d 份 → %s" % (big,
          "ACT 级 C-05 '审计纸成堆' 正确触发" if big else "漏检!"))
    ok = big == 1 and buckets.get("warn", 0) == 0
    print("DEMO %s" % ("PASS" if ok else "FAIL"))
    return 0 if ok else 1


def selftest():
    n_ok = n_all = 0

    def ck(name, cond):
        nonlocal n_ok, n_all
        n_all += 1
        if cond:
            n_ok += 1
            print("  ok  %s" % name)
        else:
            print("  FAIL %s" % name)

    # T1-T3 lpstat 双语空态解析 (I4)
    q = parse_lpstat_queue("", "lpstat: 未添加目的位置", "", "", "")
    ck("T1 zh 空目的地识别", q["no_dest_text"] and q["printers"] == [])
    q = parse_lpstat_queue("", "lpstat: No destinations added.", "", "", "")
    ck("T2 en 空目的地识别", q["no_dest_text"])
    q = parse_lpstat_queue("printer office_idle now printing office_idle-1. foo",
                           "", "system default destination: office", "office-7 root 1024 Mon", "office-3 root 512 Sun")
    ck("T3 有打印机解析", len(q["printers"]) == 1 and q["default"] == "office"
       and q["active_jobs"] == 1 and q["done_jobs"] == 1)

    # T4-T6 任务计数
    ck("T4 任务计数", count_jobs("office-12 root 100 Tue\noffice-13 root 100 Tue") == 2)
    ck("T5 非任务行不计", count_jobs("") == 0)
    ck("T6 井号任务名", count_jobs("hp-laserjet_2-99 root 1 Mon") == 1)

    # T7-T9 spool 条目分类
    e = classify_spool_entry("d00041-001")
    ck("T7 d条目=job-data", e["kind"] == "job-data" and e["job"] == 41 and not e["sys"])
    e = classify_spool_entry("c00041")
    ck("T8 c条目=control", e["kind"] == "control")
    e = classify_spool_entry("d00041")
    ck("T9 系统卷宗目录", e["sys"] and e["kind"] == "job-dir-sys")

    # T10-T14 体积分档边界 (偏态口径)
    ck("T10 零字节=zero", size_bucket(0) == "zero")
    ck("T11 1MiB 整点=mid 边界进 warn", size_bucket(1024 * 1024) == "warn")
    ck("T12 10MiB=big", size_bucket(10 * 1024 * 1024) == "big")
    ck("T13 小文件=tiny", size_bucket(1023) == "tiny")
    ck("T14 9MiB=warn", size_bucket(9 * 1024 * 1024) == "warn")

    # T15-T17 conf 解析 (顶级指令全收, 缩进子指令跳过)
    cf = parse_conf("# PreserveJobHistory No\nPreserveJobHistory No\nMaxJobs 100\n  Order deny,allow\nBrowsing Yes\n")
    ck("T15 注释不误读", "PreserveJobHistory" not in parse_conf("# PreserveJobHistory No\n") and
       parse_conf("PreserveJobHistory No")["PreserveJobHistory"] == "No")
    ck("T16 已知指令收", cf.get("MaxJobs") == "100")
    ck("T17 缩进子指令跳过/顶级全收",
       "Order" not in cf and cf.get("Browsing") == "Yes")

    # T18-T20 裁决引擎 (I1/I2)
    nt0 = {"cupsd_procs": 1, "launchd_mode": True, "port631_listeners": 0, "version": "2.3.4"}
    q0 = parse_lpstat_queue("", "lpstat: 未添加目的位置", "", "", "")
    sp0 = {"state": "denied", "counts": {}, "sudo_hint": "x"}
    lg0 = {"state": "empty", "files": [], "total": 0}
    cf0 = {"state": "ok", "directives": {}, "notable": [
        {"key": "PreserveJobHistory", "configured": None, "effective": "Yes", "default": "Yes", "is_default": True},
        {"key": "MaxLogSize", "configured": None, "effective": "1048576", "default": "1048576", "is_default": True}],
        "sudo_hint": "x"}
    br0 = {"candidates": []}
    v, code = build_verdicts(q0, sp0, lg0, cf0, nt0, br0)
    ids = {i for i, _, _ in v}
    ck("T18 活着但空≠错误(I1)", any(i == "C-03" and s == "INFO" for i, s, _ in v))
    ck("T19 空日志+活守护=NOTICE非WARN(I2)", any(i == "C-05" and s == "NOTICE" for i, s, _ in v))
    ck("T20 干净机器退出码0", code == 0)

    # T21-T23 脏机器裁决
    lg1 = {"state": "ok", "files": [{"name": "error_log", "size": 13 * 1024 * 1024, "bucket": "big"}], "total": 13 * 1024 * 1024}
    nt1 = dict(nt0, port631_listeners=1)
    sp1 = {"state": "ok", "counts": {"job-data": 3}, "sudo_hint": "x"}
    v, code = build_verdicts(q0, sp1, lg1, cf0, nt1, br0)
    ck("T21 大日志触发ACT", any(i == "C-05" and s == "ACT" for i, s, _ in v))
    ck("T22 631暴露触发ACT", any(i == "C-10" and s == "ACT" for i, s, _ in v))
    ck("T23 脏机器退出码2", code == 2)

    # T24-T26 分类器鲁棒 (I3/I7)
    ck("T24 缺失目录", classify_dir("/nonexistent/cupslens_probe") == "missing")
    ck("T25 文件当目录", classify_dir("/etc/hosts") == "other")
    # T26-T28 diff 考古引擎离线验证 (tempfile, 不碰 /etc)
    import tempfile
    with tempfile.TemporaryDirectory() as td:
        empty_conf = os.path.join(td, "a.conf")
        ck("T26 conf 缺失态", probe_conf(empty_conf)["state"] == "missing")
        cur = os.path.join(td, "b.conf")
        base = cur + ".default"
        with open(cur, "w") as f:
            f.write("MaxJobs 42\nWebInterface Yes\n")
        with open(base, "w") as f:
            f.write("MaxJobs 500\nBrowsing On\n")
        pc = probe_conf(cur)
        d = pc["diff"]
        ck("T27 diff 三类齐全", "changed MaxJobs: 500 -> 42" in d
           and "added WebInterface Yes" in d and "removed Browsing (默认 On)" in d)
        ck("T28 diff 触发安全 ACT", build_verdicts(
            q0, sp0, lg0, pc, nt0, br0)[1] == 2
            and any(i == "C-12" and s == "ACT" for i, s, _ in build_verdicts(q0, sp0, lg0, pc, nt0, br0)[0]))
        clean = os.path.join(td, "c.conf")
        with open(clean + ".default", "w") as f:
            f.write("MaxJobs 42\n")
        with open(clean, "w") as f:
            f.write("MaxJobs 42\n")
        vc = build_verdicts(q0, sp0, lg0, probe_conf(clean), nt0, br0)[0]
        ck("T29 无差异=C-12 INFO", any(i == "C-12" and s == "INFO" for i, s, _ in vc))
    e = classify_spool_entry("x00099-005")
    ck("T30 x条目=request", e["kind"] == "request" and e["seq"] == 5)

    print("SELFTEST %d/%d %s" % (n_ok, n_all, "PASS" if n_ok == n_all else "FAIL"))
    return 0 if n_ok == n_all else 1


def main():
    cmd = sys.argv[1] if len(sys.argv) > 1 else "report"
    if cmd in ("report", "all"):
        return full_report(json_out="--json" in sys.argv)
    if cmd in ("queue", "spool", "logs", "conf", "net", "browser", "demo", "selftest"):
        if cmd == "demo":
            return demo()
        if cmd == "selftest":
            return selftest()
        return _single(cmd)
    print(__doc__)
    return 0


def _single(which):
    if which == "queue":
        q = probe_queue()
        print(json.dumps(q, ensure_ascii=False, indent=1))
    elif which == "spool":
        print(json.dumps(probe_spool(), ensure_ascii=False, indent=1))
    elif which == "logs":
        print(json.dumps(probe_logs(), ensure_ascii=False, indent=1))
    elif which == "conf":
        print(json.dumps(probe_conf(), ensure_ascii=False, indent=1))
    elif which == "net":
        print(json.dumps(probe_net(), ensure_ascii=False, indent=1))
    elif which == "browser":
        print(json.dumps(probe_browser(), ensure_ascii=False, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
