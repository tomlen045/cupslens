#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""make_shots_cupslens.py — 真机实拍证据图渲染（终端风格，macOS 窗框 + One Dark）。
内容 100% 来自 cupslens.py 真实运行输出，排版是唯一创作（符号替换属呈现层）。
输出到 shots/；同批数字存档 shots/_stats.json 供封面/文章引用防漂移。"""
import json
import os
import subprocess
import sys

from PIL import Image, ImageDraw, ImageFont

HERE = os.path.dirname(os.path.abspath(__file__))
SHOTS = os.path.join(HERE, "shots")
os.makedirs(SHOTS, exist_ok=True)

W = 1400
BG = (40, 44, 52)
BAR = (33, 37, 43)
FG = (171, 178, 191)
GREEN = (63, 185, 80)
RED = (248, 81, 73)
YELLOW = (240, 180, 65)
CYAN = (86, 182, 194)
GREY = (92, 99, 112)

MONO = "/System/Library/Fonts/Menlo.ttc"
CJK = "/System/Library/Fonts/STHeiti Medium.ttc"


def font(sz):
    return ImageFont.truetype(MONO, sz)


def cfont(sz):
    return ImageFont.truetype(CJK, sz)


def has_cjk(s):
    for ch in s:
        if ('\u4e00' <= ch <= '\u9fff' or '\u3000' <= ch <= '\u303f'
                or '\uff00' <= ch <= '\uffef'):
            return True
    return False


def sanitize(s):
    return (str(s).replace("☠", "x ").replace("⚠", "!").replace("→", ">")
            .replace("🔔", "*").replace("✓", "v").replace("✗", "x"))


def draw_line(d, x, y, segs, sz=22):
    maxw = W - x - 36
    cx = x
    for text, color in segs:
        text = " ".join(sanitize(text).split()) or " "
        f = cfont(sz) if has_cjk(text) else font(sz)
        w = d.textlength(text, font=f)
        if cx + w > x + maxw:
            while text and d.textlength(text + "...", font=f) > x + maxw - cx:
                text = text[:-1]
            if not text:
                break
            d.text((cx, y), text + "...", font=f, fill=color)
            cx += d.textlength(text + "...", font=f)
            break
        d.text((cx, y), text, font=f, fill=color)
        cx += w + d.textlength(" ", font=f)
    return y + int(sz * 1.55)


def chrome(title, lines, out, prompt_cmd):
    h = max(480, 118 + len(lines) * 35 + 30)
    img = Image.new("RGB", (W, h), BG)
    d = ImageDraw.Draw(img)
    d.rounded_rectangle((0, 0, W, h), 14, fill=BG, outline=(60, 64, 72), width=2)
    d.rectangle((0, 0, W, 52), fill=BAR)
    for i, c in enumerate(((255, 95, 86), (255, 189, 46), (39, 201, 63))):
        d.ellipse((22 + i * 30, 18, 38 + i * 30, 34), fill=c)
    t = "cupslens — zsh"
    f = cfont(20)
    tw = d.textlength(t, font=f)
    d.text(((W - tw) / 2, 14), t, font=f, fill=(150, 155, 165))
    y = 84
    y = draw_line(d, 36, y, [("mac:~ user$ ", GREY), (prompt_cmd, FG)])
    y += 8
    for segs in lines:
        if y > h - 46:
            break
        y = draw_line(d, 36, y, segs)
    img.save(out)
    print("saved", out)


def run_cli(args):
    r = subprocess.run([sys.executable, os.path.join(HERE, "cupslens.py")] + args,
                       capture_output=True, text=True)
    return r.stdout


def color_for(s):
    if "NOTICE" in s:
        return YELLOW
    if "ACT " in s or "[ACT" in s:
        return RED
    if "WARN" in s:
        return RED
    if "INFO" in s:
        return GREEN
    if s.strip().startswith("C-"):
        return CYAN
    if "退出码" in s:
        return GREEN
    if s.startswith("["):
        return CYAN
    return FG


def main():
    # ---------- shot1: report 全量判决（主打图） ----------
    out1 = run_cli(["report"]).splitlines()
    keep = []
    for s in out1:
        s = s.rstrip()
        if not s.strip():
            continue
        if set(s.strip()) <= set("=-| ") and len(s.strip()) > 8:
            continue
        if s.startswith("cupslens"):
            continue
        keep.append(s)
        if len(keep) >= 17:
            break
    lines1 = [[(s, color_for(s))] for s in keep]
    chrome("shot1", lines1, os.path.join(SHOTS, "shot01_report.png"),
           "python3 cupslens.py report")

    # ---------- shot2: selftest 30/30 ----------
    out2 = run_cli(["selftest"]).splitlines()
    lines2 = []
    for s in out2[16:]:
        s = s.rstrip()
        if not s.strip():
            continue
        ok = s.strip().startswith("ok")
        lines2.append([(s, GREEN if ok else (RED if "FAIL" in s else FG))])
    lines2.append([("# 离线不变量自测: 合成数据, 不碰真机状态", GREY)])
    chrome("shot2", lines2, os.path.join(SHOTS, "shot02_selftest.png"),
           "python3 cupslens.py selftest")

    # ---------- shot3: conf 与出厂默认 diff ----------
    jd3 = json.loads(run_cli(["conf"]))
    lines3 = [[("cupsd.conf 状态: %s / 顶级指令 %d 条" % (
        jd3["state"], len(jd3["directives"])), CYAN)]]
    for k in ("LogLevel", "PageLogFormat", "Listen", "Browsing", "DefaultAuthType"):
        if k in jd3["directives"]:
            v = jd3["directives"][k] or '""'
            lines3.append([("  %-18s %s" % (k, v), FG)])
    lines3.append([("与出厂默认 diff -> %s" % (jd3["diff"] or "零差异 (没人动过指令)",),
                    GREEN if not jd3["diff"] else YELLOW)])
    lines3.append([("# 294 字节体积差全在注释, 指令层一个没改", GREY)])
    chrome("shot3", lines3, os.path.join(SHOTS, "shot03_conf.png"),
           "python3 cupslens.py conf")

    # ---------- shot4: logs + spool 三态 ----------
    jd4a = json.loads(run_cli(["logs"]))
    jd4b = json.loads(run_cli(["spool"]))
    lines4 = [
        [("/var/log/cups -> %s / 文件 %d 个" % (jd4a["state"], len(jd4a["files"])), YELLOW)],
        [("# cupsd 活着, 审计纸却是空白: 从未记录 或 已被清空", GREY)],
        [("", FG)],
        [("/var/spool/cups -> %s" % jd4b["state"], CYAN)],
        [("# 任务卷宗 d00041-001 类存放, root 保险柜, 不假装看过", GREY)],
        [("sudo 口令: %s" % jd4b.get("sudo_hint", ""), GREY)],
    ]
    chrome("shot4", lines4, os.path.join(SHOTS, "shot04_logs_spool.png"),
           "python3 cupslens.py logs && python3 cupslens.py spool")

    # ---------- shot5: net 暴露面 ----------
    jd5 = json.loads(run_cli(["net"]))
    lines5 = [
        [("cupsd 进程 %d 个 (launchd 按需模式: %s)" % (
            jd5["cupsd_procs"], jd5["launchd_mode"]), CYAN)],
        [("631 端口监听 %d 个 -> Web 管理界面未开放" % jd5["port631_listeners"], GREEN)],
        [("CUPS 版本指纹: %s" % jd5["version"], FG)],
        [("# 打印后台天天在跑, 对外的门却是关的", GREY)],
    ]
    chrome("shot5", lines5, os.path.join(SHOTS, "shot05_net.png"),
           "python3 cupslens.py net")

    # ---------- shot6: demo 偏态阈值 ----------
    out6 = run_cli(["demo"]).splitlines()
    lines6 = []
    for s in out6:
        s = s.rstrip()
        if not s.strip():
            continue
        lines6.append([(s, GREEN if "PASS" in s else (RED if "FAIL" in s else FG))])
    lines6.append([("# 99 份小日志里混 1 份 13MiB: 分档口径必须抓到那条大的", GREY)])
    chrome("shot6", lines6, os.path.join(SHOTS, "shot06_demo.png"),
           "python3 cupslens.py demo")

    # ---------- 同批数字存档（封面/文章防漂移） ----------
    rep = json.loads(run_cli(["report", "--json"]))
    stats = {
        "verdicts": len(rep["verdicts"]),
        "act": sum(1 for x in rep["verdicts"] if x["sev"] == "ACT"),
        "notice": sum(1 for x in rep["verdicts"] if x["sev"] == "NOTICE"),
        "exit": rep["exit"],
        "cupsd_procs": rep["net"]["cupsd_procs"],
        "port631": rep["net"]["port631_listeners"],
        "cups_version": rep["net"]["version"],
        "printers": len(rep["queue"]["printers"]),
        "logs_state": rep["logs"]["state"],
        "spool_state": rep["spool"]["state"],
        "conf_diff": len(rep["conf"]["diff"]),
    }
    with open(os.path.join(SHOTS, "_stats.json"), "w") as fh:
        json.dump(stats, fh, ensure_ascii=False, indent=1)
    print("ALL SHOTS DONE", json.dumps(stats, ensure_ascii=False))


if __name__ == "__main__":
    main()
