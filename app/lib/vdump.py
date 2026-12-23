# -*- coding: utf-8 -*-
"""用 `dumpsys activity top` 的 View Hierarchy 取代 uiautomator dump。

为什么必须换掉 uiautomator：
  设备 /data/tombstones 里 32 个 crash 有 31 个 Cmdline 是 uiautomator，
  每次 `uiautomator dump` 退出都在 __cxa_finalize 里 SIGSEGV；
  一场长跑要起几十个 uiautomator 进程，最终把 zygote64 拖到
  "Failed to reach single-threaded state: wait_time = 4210" 直接 SIGABRT，
  system_server 重启 → 整机软重启 → 跑步会话丢失（CHK2K 就是这么没的）。
  `dumpsys activity top` 只是 Binder 读系统服务，不开新 Java 进程，安全。

输出：uiautomator 兼容的 XML（class / resource-id / bounds），
      让 run_mm.py 里既有的 find_node() 不用改。

坐标：dumpsys 每行给的是**相对父容器**的 l,t-r,b，按缩进层级逐级累加得到屏幕绝对坐标。

离屏页污染（务必保留这段过滤）：
  `dumpsys activity top` 会把 ViewPager 预布局的**离屏页**也打出来。
  实测「运动」页的起跑钮 section_img_sport_entrance_begin 被算到
  (1454,1336,1785,1642) / 中心 (1619,1489)，而屏幕只有 1080x1920 ——
  它的父容器 x 偏移是 1080（一整屏），整棵子树在屏幕外。
  不做裁剪时 run_mm.goto_track() 会点到 x=1619 的空处，
  于是死循环「进运动页 → 点不到 → wait_activity 超时」，
  WebUI 的一条龙就卡在 stage=进运动页，新任务全被 400 拒绝。
  所以：某层 abs 矩形与屏幕不相交时，整棵子树丢弃。
"""

import os
import re
import subprocess

ADB_DEFAULT = os.environ.get("CAMPUS_ADB") or os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "runtime", "adb.exe")
SERIAL_DEFAULT = os.environ.get("ADB_SERIAL") or "127.0.0.1:16384"

LINE_RE = re.compile(
    r"^(\s*)([A-Za-z_$][\w.$]*)\{[0-9a-f]+\s+(.+?)\s+(-?\d+),(-?\d+)-(-?\d+),(-?\d+)(.*)$"
)
ID_RE = re.compile(r"#([0-9a-f]+)\s+([\w.]+):id/([\w\-.]+)")


def _sh(adb, serial, cmd, t=60):
    p = subprocess.run([adb, "-s", serial, "shell", cmd], capture_output=True, timeout=t)
    return ((p.stdout or b"") + (p.stderr or b"")).decode("utf-8", "replace").strip()


_SCREEN = {"w": 0, "h": 0}
_STATS = {"dropped": 0}


def screen_size(adb=ADB_DEFAULT, serial=SERIAL_DEFAULT):
    """屏幕物理分辨率（缓存）。dumpsys activity top 里没有 Display 行，得单独问 wm。"""
    if _SCREEN["w"] > 0:
        return (_SCREEN["w"], _SCREEN["h"])
    try:
        out = _sh(adb, serial, "wm size", 20)
        m = re.search(r"(\d+)\s*x\s*(\d+)", out)
        if m:
            _SCREEN["w"], _SCREEN["h"] = int(m.group(1)), int(m.group(2))
    except Exception:
        pass
    if _SCREEN["w"] <= 0:
        _SCREEN["w"], _SCREEN["h"] = 1080, 1920
    return (_SCREEN["w"], _SCREEN["h"])



def grab(adb=ADB_DEFAULT, serial=SERIAL_DEFAULT, outdir=".", name="v"):
    """dump 到设备再拉回来，返回本地文件路径。"""
    remote = "/sdcard/_%s.txt" % name
    local = os.path.join(outdir, "_%s.txt" % name)
    _sh(adb, serial, "dumpsys activity top > %s 2>/dev/null" % remote)
    subprocess.run([adb, "-s", serial, "pull", remote, local],
                   capture_output=True, timeout=60)
    return local


def parse(path, screen=None):
    """返回 [{cls, full, rid, abs:(l,t,r,b), activity, depth}]，绝对屏幕坐标。

    完全在屏幕外的子树会被整棵丢掉（ViewPager 离屏页），见模块 docstring。
    """
    W, H = screen if screen else screen_size()
    nodes = []
    stack = []          # (depth, abs_l, abs_t, on_screen)
    cur_activity = None
    in_hierarchy = False
    dropped = 0
    with open(path, encoding="utf-8", errors="replace") as f:
        for raw in f:
            line = raw.rstrip("\n")
            if line.startswith("  ACTIVITY "):
                cur_activity = line.split("ACTIVITY", 1)[1].strip().split()[0]
                in_hierarchy = False
                stack = []
                continue
            if "View Hierarchy:" in line:
                in_hierarchy = True
                stack = []
                continue
            if not in_hierarchy:
                continue
            m = LINE_RE.match(line)
            if not m:
                continue
            indent, cls, flags1, l, t, r, b, rest = m.groups()
            depth = len(indent)
            l, t, r, b = int(l), int(t), int(r), int(b)
            while stack and stack[-1][0] >= depth:
                stack.pop()
            pl, pt = (stack[-1][1], stack[-1][2]) if stack else (0, 0)
            p_ok = stack[-1][3] if stack else True
            in_pager = (stack[-1][4] if stack else False) or ("Pager" in cls)
            al, at, ar, ab = l + pl, t + pt, r + pl, b + pt
            # ViewPager 的每一页都被排到 x = page*屏幕宽，dumpsys 不输出 scrollX，
            # 所以「当前显示的页」在数据里可能是 raw x=1080 的离屏页。
            # 对 Pager 内的节点做横向绕回：al>=W 时减掉整数倍屏宽，
            # 否则「运动」页的起跑钮会算成 (1619,1489)，tap 出去点空。
            if in_pager and al >= W and (ar - al) <= W:
                k = al // W
                al, ar = al - W * k, ar - W * k
                shifted = True
            else:
                shifted = False
            # 与屏幕是否有交集；仍无交集说明是真的离屏，整棵子树作废
            on_screen = p_ok and not (ar <= 0 or ab <= 0 or al >= W or at >= H)
            stack.append((depth, al, at, on_screen, in_pager))
            if not on_screen:
                dropped += 1
                continue
            rid = None
            mid = ID_RE.search(rest)
            if mid:
                rid = mid.group(3)
            nodes.append({
                "cls": cls.split(".")[-1],
                "full": cls,
                "rid": rid,
                "abs": (al, at, ar, ab),
                "flags": flags1,
                "activity": cur_activity,
                "depth": depth,
            })
    if dropped:
        _STATS["dropped"] = dropped
    return nodes


def to_xml(nodes, path):
    """写成 uiautomator 兼容 XML，供 run_mm.find_node() 直接复用。"""
    out = ['<?xml version="1.0" encoding="UTF-8"?>', "<hierarchy>"]
    for n in nodes:
        l, t, r, b = n["abs"]
        if r <= l or b <= t:
            continue
        attrs = 'class="%s" bounds="[%d,%d][%d,%d]"' % (n["full"], l, t, r, b)
        if n["rid"]:
            attrs += ' resource-id="com.huawei.health:id/%s"' % n["rid"]
        out.append("  <node %s />" % attrs)
    out.append("</hierarchy>")
    with open(path, "w", encoding="utf-8") as f:
        f.write("\n".join(out))
    return path


def top(adb=ADB_DEFAULT, serial=SERIAL_DEFAULT, outdir=".", name="v"):
    """一步到位：抓 + 解析 + 写 XML，返回 XML 路径。"""
    txt = grab(adb, serial, outdir, name)
    W, H = screen_size(adb, serial)
    nodes = parse(txt, (W, H))
    return to_xml(nodes, os.path.join(outdir, "_%s.xml" % name))


def find(nodes, rid=None, cls=None, minw=1, minh=1, pick="first", activity=None):
    hits = []
    for n in nodes:
        if rid and n["rid"] != rid:
            continue
        if cls and cls not in n["cls"]:
            continue
        if activity and n["activity"] and activity not in n["activity"]:
            continue
        l, t, r, b = n["abs"]
        if r - l < minw or b - t < minh:
            continue
        hits.append(n)
    if not hits:
        return None
    if pick == "last":
        return hits[-1]
    if pick == "biggest":
        return max(hits, key=lambda n: (n["abs"][2] - n["abs"][0]) * (n["abs"][3] - n["abs"][1]))
    if pick == "widest":
        return max(hits, key=lambda n: (n["abs"][2] - n["abs"][0]))
    return hits[0]


def center(n):
    l, t, r, b = n["abs"]
    return ((l + r) // 2, (t + b) // 2)


def _selftest():
    d = os.path.dirname(os.path.abspath(__file__))
    txt = grab(outdir=d)
    nodes = parse(txt)
    acts = {}
    for n in nodes:
        acts[n["activity"]] = acts.get(n["activity"], 0) + 1
    print("total nodes:", len(nodes))
    for a, c in acts.items():
        print("  %-55s %d" % (a, c))
    for rid in ("section_img_sport_entrance_begin", "track_main_page_btn_stop",
                "track_main_page_btn_pause", "dialog_btn_positive", "dialog_one_btn",
                "hw_main_tabs", "content"):
        n = find(nodes, rid=rid)
        print("rid=%-38s -> %s" % (rid, center(n) if n else None))
    p = to_xml(nodes, os.path.join(d, "_v.xml"))
    print("xml ->", p, os.path.getsize(p), "bytes")


if __name__ == "__main__":
    _selftest()
