# -*- coding: utf-8 -*-
"""run_mm.py - MuMu 校园跑一条龙：进运动页 → 同时挂 steps_direct（步数）+ alt_ab（海拔）→ 跑 → 结束。
用法:
  python run_mm.py --dist 2000 --speed 11 --tag M1 [--amp 1.2] [--no-alt]
"""
import argparse, json, math, os, re, subprocess, sys, time, urllib.request
from datetime import datetime

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import vdump

_SCR = None

LIB_DIR = os.path.dirname(os.path.abspath(__file__))
APP_DIR = os.path.dirname(LIB_DIR)
ADB = os.environ.get("CAMPUS_ADB") or os.path.join(APP_DIR, "runtime", "adb.exe")
PY = os.environ.get("CAMPUS_PY") or os.path.join(APP_DIR, "runtime", "python", "python.exe")
STEPS = os.path.join(LIB_DIR, "frida", "steps_direct.py")
ALT = os.path.join(LIB_DIR, "frida", "alt_ab.py")
UIDUMP = os.path.join(LIB_DIR, "frida", "uidump.py")
OUT = os.environ.get("CAMPUS_RUN_LOG") or os.path.normpath(os.path.join(APP_DIR, "..", "logs", "run"))
os.makedirs(OUT, exist_ok=True)
PKG = "com.huawei.health"
ACT_MAIN = "com.huawei.health/.MainActivity"

# ---------------- 多开实例寻址 ----------------
# MuMu 第 n 个实例：adb_port = 16384 + 32*n（实测 vm0=16384, vm1=16416）
# 每个实例配一份 server.js：PORT = 3000 + n
# frida-server 都监听容器内 27042，靠 adb forward 映射到本机不同端口避免串台
def _early_vm():
    for i, a in enumerate(sys.argv):
        if a == "--vm" and i + 1 < len(sys.argv):
            return int(sys.argv[i + 1])
        if a.startswith("--vm="):
            return int(a.split("=", 1)[1])
    return 0


# ---------------- 实例白名单 ----------------
# 由启动器按 config/campusrun.json 的 instances 注入；未设置时只启用实例 0。
def _allowed():
    raw = os.environ.get("CAMPUS_ALLOWED_VMS", "0")
    return tuple(int(x.strip()) for x in raw.split(",") if x.strip().isdigit())


ALLOWED_VM = _allowed()


VM = _early_vm()
if VM not in ALLOWED_VM:
    sys.stderr.write(
        "[REFUSE] --vm %d 不在白名单 %s 内。\n"
        % (VM, list(ALLOWED_VM)))
    sys.exit(9)
ADB_PORT = 16384 + 32 * VM
SERIAL = "127.0.0.1:%d" % ADB_PORT
FRIDA_PORT = 27042 + VM
SRV = os.environ.get("CAMPUS_SRV_URL") or ("http://127.0.0.1:%d" % (3000 + VM))


def log(m):
    print("[%s] %s" % (time.strftime("%H:%M:%S"), m), flush=True)


def _reconnect():
    subprocess.run([ADB, "connect", SERIAL], capture_output=True, timeout=20)
    time.sleep(1.0)


def sh(cmd, t=40, retry=True):
    p = subprocess.run([ADB, "-s", SERIAL, "shell", cmd], capture_output=True, timeout=t)
    out = (p.stdout or b"").decode("utf-8", "replace").strip()
    err = (p.stderr or b"").decode("utf-8", "replace").strip()
    msg = (out + "\n" + err).strip()
    # adb daemon 会自己重启、把 transport 掉线；掉线时 shell 命令静默失败，
    # 表现为 "device 'xx' not found" / "device offline"。断线就重连一次再跑。
    if retry and ("not found" in msg or "offline" in msg or "no devices" in msg):
        log("adb 掉线，重连: %s" % msg.splitlines()[-1][:80])
        _reconnect()
        return sh(cmd, t, retry=False)
    return msg


def top_activity():
    for line in sh("dumpsys activity activities | grep topResumedActivity").splitlines():
        if "topResumedActivity" in line:
            return line.split(" u0 ")[-1].split(" t")[0].strip()
    return ""


def wait_activity(exp, limit=140):
    for _ in range(limit):
        a = top_activity()
        if exp in a:
            return a
        time.sleep(0.5)
    return top_activity()


def tap(x, y, w=1.0):
    sh("input tap %d %d" % (x, y))
    time.sleep(w)


def longpress(x, y, ms=3400):
    sh("input swipe %d %d %d %d %d" % (x, y, x, y, ms))
    time.sleep(3.0)


def shot(name):
    dst = os.path.join(OUT, name)
    sh("screencap -p /sdcard/_s.png")
    subprocess.run([ADB, "-s", SERIAL, "pull", "/sdcard/_s.png", dst], capture_output=True, timeout=40)
    log("shot -> " + dst)
    return dst


def repair_frida_link(why=""):
    """把 frida 链路（adb forward + frida-server）拉回可用状态。

    adb server 重启会静默清空所有 forward，frida-server 进程却还活着，
    于是每次 attach 都秒回 `unable to connect to remote frida-server`。
    2026-12-14 19:59 那轮就是这样：dump 全废 → 找不到运动 tab 和起跑钮 →
    走 am start 兜底 → App 拿模拟器出厂点当首点 → 1,410.98 公里脏记录。
    dump() 和 mount() 在遇到连接错误时都调这里，再重试。
    """
    log("frida 链路修复%s" % ((": " + why) if why else ""))
    frida_forward()
    if not _frida_alive():
        sh("kill -9 $(pidof frida-server) 2>/dev/null")
        time.sleep(1.5)
        sh("rm -f /data/local/tmp/frida.log")
        sh("nohup /data/local/tmp/frida-server > /data/local/tmp/frida.log 2>&1 &")
        time.sleep(4)
        frida_forward()
    ok = _forward_ok() and _frida_alive()
    log("frida 链路修复结果: %s" % ("ok" if ok else "仍然失败"))
    return ok


def dump(name, want_text=True, timeout=10):
    """抓界面节点树，返回 uiautomator 兼容的 XML 本地路径。

    不再用 `uiautomator dump`：设备 /data/tombstones 里 32 个 crash 有 31 个
    Cmdline 是 uiautomator，它每次退出都在 __cxa_finalize 里 SIGSEGV。
    一场长跑要起几十个 uiautomator，最终把 zygote64 拖到
    "Failed to reach single-threaded state" 直接 SIGABRT，
    system_server 重启 → 整机软重启 → 会话丢失（CHK2K 就是这么挂的）。

    两条替代路径，都不新开 Java 进程：
      1) frida 遍历 View 树（frida/uidump.py）—— 唯一能拿到 text 和 Dialog 的办法，
         但 App 忙时 Java.choose 会卡，所以有硬超时；
      2) `dumpsys activity top` 的 View Hierarchy（vdump.py）—— 0.3 秒，
         有 class/resource-id/bounds，没有 text，也看不到 Dialog 窗口。
    找按钮一律用 resource-id + dumpsys（快且稳）；只有读详情页文字才用 frida。
    """
    local = os.path.join(OUT, "_%s.xml" % name)
    if want_text:
        apid = app_pid()
        if apid > 0:
            # 重试两次：App 刚冷启动时 Java.choose 会卡满超时，
            # 等它闲下来第二次通常 0.3 秒就出结果。
            # 每次都先删旧文件，否则上一轮的同名 dump 会被当成这次的结果。
            link_broken = False
            for attempt in (1, 2):
                if os.path.exists(local):
                    try:
                        os.remove(local)
                    except Exception:
                        pass
                try:
                    _r = subprocess.run(
                        [PY, UIDUMP, str(apid), local],
                        capture_output=True, timeout=timeout + (attempt - 1) * 10,
                        env=dict(os.environ, FRIDA_DEV="127.0.0.1:%d" % FRIDA_PORT,
                                 PYTHONIOENCODING="utf-8"))
                    if os.path.exists(local) and os.path.getsize(local) > 500:
                        return local
                    _err = (_r.stderr or b"").decode("utf-8", "replace")
                    _out = (_r.stdout or b"").decode("utf-8", "replace")
                    if "unable to connect to remote frida-server" in (_err + _out) \
                            or "ServerNotRunningError" in (_err + _out):
                        link_broken = True
                    log("   界面(frida) rc=%s out=%s err=%s" % (
                        _r.returncode, _out.strip()[:120], _err.strip()[-260:]))
                except Exception as _e:
                    log("   界面(frida)第%d次超时%s" % (attempt, "" if attempt == 1 else "，退回 dumpsys"))
                    # 超时被 kill 前可能已经把 XML 写好了（uidump 卡在 detach/析构上），
                    # 这时文件是有效的，不能白白丢掉再被 dumpsys 覆盖成无 text 版
                    if os.path.exists(local) and os.path.getsize(local) > 500:
                        try:
                            _probe = open(local, encoding="utf-8", errors="replace").read()
                            if 'text="' in _probe:
                                log("   界面(frida)超时但文件已写好，直接用")
                                return local
                        except Exception:
                            pass
                # uidump 明确报连不上 frida-server 时，先把链路修回来再重试，
                # 否则后面每一处 dump 都要白等一次超时（19:59 那轮连挂 6 次）。
                if attempt == 1 and link_broken:
                    link_broken = False
                    repair_frida_link("uidump 连不上 frida-server")
                apid = app_pid()
                if apid <= 0:
                    break
    try:
        vdump.top(adb=ADB, serial=SERIAL, outdir=OUT, name=name)
    except Exception as e:
        log("!! 取界面失败(%s): %s" % (name, e))
    if os.path.exists(local) and os.path.getsize(local) > 500:
        return local
    return ""


def read_detail(xml):
    """直接读 uiautomator dump 把详情页文字拼成一行。
    以前是 subprocess.run([PY, UITXT, ...], timeout=40)：内存吃紧时
    起一个 Python 进程要几十秒，一超时就 TimeoutExpired 把整轮判失败，
    明明记录已经存好了。现在是同进程内正则，零开销。"""
    import re
    try:
        d = open(xml, encoding="utf-8", errors="replace").read()
    except Exception:
        return ""
    texts = [t for t in re.findall(r'text="([^"]*)"', d) if t.strip()]
    if not texts:
        return ""
    return " | ".join(texts)


def screen_size():
    """屏幕物理分辨率，缓存。用于校验 dump 里算出来的坐标是否落在屏幕内。"""
    global _SCR
    if _SCR:
        return _SCR
    try:
        m = re.search(r"(\d+)\s*x\s*(\d+)", sh("wm size"))
        if m:
            _SCR = (int(m.group(1)), int(m.group(2)))
    except Exception:
        pass
    if not _SCR:
        _SCR = (1080, 1920)
    return _SCR


def find_node(xml, rid_part, text_eq=None):
    """从 dump 里按 resource-id 片段（可选按 text 精确匹配）取控件中心点坐标。
    存在的理由：华为健康运动页的布局会随版本/子 tab 数量变化。
    起跑圆钮曾经在 (539,1155)，后来顶栏子 tab 从 5 个变成 6 个（多了「骑行」），
    整页下移，起跑钮落到 (539,1489) —— 硬编码坐标直接点空，
    goto_track() 超时后回退 am start，App 就当成「室内跑步」。

    **屏幕外坐标一律丢弃**：`dumpsys activity top` 会把 ViewPager 预布局的
    离屏页也打出来，累加祖先偏移后起跑钮被算到 (1619,1489)，
    而屏幕只有 1080 宽。这种坐标 tap 出去什么也点不到，
    会让 goto_track() 死循环到「一条龙不启动」。宁可返回 None 走兜底坐标。
    """
    import re
    try:
        txt = open(xml, encoding="utf-8", errors="replace").read()
    except Exception:
        return None
    W, H = screen_size()
    for m in re.finditer(r'<node[^>]*>', txt):
        tag = m.group(0)
        if rid_part and rid_part not in tag:
            continue
        if text_eq is not None:
            t = re.search(r'\stext="([^"]*)"', tag)
            if not t or t.group(1) != text_eq:
                continue
        b = re.search(r'bounds="\[(-?\d+),(-?\d+)\]\[(-?\d+),(-?\d+)\]"', tag)
        if not b:
            continue
        x1, y1, x2, y2 = (int(v) for v in b.groups())
        if x2 <= x1 or y2 <= y1:
            continue
        cx, cy = (x1 + x2) // 2, (y1 + y2) // 2
        if cx < 0 or cy < 0 or cx >= W or cy >= H:
            log("   %s 坐标 (%d,%d) 在屏幕外，丢弃" % (rid_part or text_eq, cx, cy))
            continue
        return (cx, cy)
    return None


def tap_node(xml, rid_part, fallback, wait=2.5, label=""):
    """按 resource-id 点控件，取不到坐标才用 fallback。"""
    p = find_node(xml, rid_part) if xml else None
    if p:
        tap(p[0], p[1], wait)
        return p
    tap(fallback[0], fallback[1], wait)
    if label:
        log("!! 未找到 %s，用兜底坐标 %s" % (label, fallback))
    return fallback


def dismiss_profile_dialog(xml=None):
    """关闭「完善个人信息」弹窗（按钮 resource-id: dialog_btn_negative / 文本 稍后）。"""
    if xml is None:
        xml = dump("dlg")
    if not xml:
        return False
    try:
        txt = open(xml, encoding="utf-8", errors="replace").read()
    except Exception:
        return False
    if "完善个人信息" not in txt and "delta_dialog" not in txt:
        return False
    p = find_node(xml, "com.huawei.health:id/dialog_btn_negative", "稍后")
    if p is None:
        p = find_node(xml, "", "稍后")
    if p is None:
        p = (305, 1788)
    tap(p[0], p[1], 2.0)
    log("关闭「完善个人信息」弹窗 -> %s" % (p,))
    return True


def handle_permission_activity():
    """位置权限弹窗（GrantPermissionsActivity）：点「仅在使用该应用时允许」。"""
    act = top_activity()
    if "GrantPermissions" not in act and "permissioncontroller" not in act:
        return False
    ns = ui_nodes("perm", tries=2)
    n = vdump.find(ns, rid="permission_allow_foreground_only_button")
    if n is None:
        n = vdump.find(ns, rid="permission_allow_one_time_button")
    if n is not None:
        p = vdump.center(n)
    else:
        p = (540, 1275)
    tap(p[0], p[1], 2.0)
    log("位置权限弹窗 -> 点「仅在使用该应用时允许」%s" % (p,))
    return True


def dismiss_popups(tag="pop", deep=False):
    """清掉启动/起跑时可能挡路的弹窗（完善个人信息 / 位置权限）。

    deep=True 时，若 frida View 树仍未发现弹窗，再用系统 uiautomator dump 兜底。
    Frida 只遍历当前 Activity 的窗口，看不到叠在上面的 Dialog；deep 只放在
    起跑失败后的重试路径上，正常路径不额外启动 uiautomator（避免反复 SIGSEGV）。
    """
    hit = False
    for _ in range(3):
        act = top_activity()
        if "GrantPermissions" in act or "permissioncontroller" in act:
            hit = handle_permission_activity() or hit
            time.sleep(1.0)
            continue
        # 只在还没挂 steps_direct 时用 frida 文本 dump；挂了就跳过
        xml = dump(tag) if not globals().get("_STEPS_ATTACHED") else ""
        if xml and dismiss_profile_dialog(xml):
            hit = True
            time.sleep(1.0)
            continue
        # 切号恢复后首次进 App 会弹「完善个人信息」；此时步数 frida 已挂上，
        # 不能再跳过系统 uiautomator 兜底，否则弹窗一直挡住起跑钮（实测卡 3 轮后失败）。
        if deep and not hit and top_activity().endswith("MainActivity"):
            remote = "/sdcard/_ui_%s.xml" % tag
            local = os.path.join(OUT, "_ui_%s.xml" % tag)
            sh("uiautomator dump %s >/dev/null 2>&1" % remote)
            if os.path.exists(local):
                try:
                    os.remove(local)
                except Exception:
                    pass
            subprocess.run([ADB, "-s", SERIAL, "pull", remote, local],
                           capture_output=True, timeout=30)
            if os.path.exists(local) and os.path.getsize(local) > 500 \
                    and dismiss_profile_dialog(local):
                hit = True
                time.sleep(1.0)
                continue
        break
    return hit


def api(path, body=None):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(SRV + path, data=data, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=20) as r:
        return json.loads(r.read().decode())


def status():
    try:
        return api("/api/status")
    except Exception as e:
        return {"_err": str(e)}


def _frida_alive():
    """frida-server 进程在 ≠ 能连上。

    实测（2026-12-07）：adb root 重启 adbd 后，之前起的 frida-server 进程还在
    （`ps` 能看到 root 2019），但 socket 已经废了，每次都报
    `ERR attach: unexpectedly timed out trying to sync up with agent` ——
    每个 dump 白等 6 秒，goto_sport_page 4 轮循环空转 4 分钟也进不了运动页。
    ensure_frida 只看进程名，所以完全不知道它已经死了。
    这里真连一次，能 enumerate 到进程才算活。
    """
    code = ("import frida;d=frida.get_device_manager().add_remote_device('127.0.0.1:%d');"
            "print(len(d.enumerate_processes()))" % FRIDA_PORT)
    try:
        r = subprocess.run([PY, "-c", code], capture_output=True, timeout=25,
                           env=dict(os.environ, PYTHONIOENCODING="utf-8"))
        out = (r.stdout or b"").decode("utf-8", "replace").strip()
        return r.returncode == 0 and out.isdigit() and int(out) > 0
    except Exception:
        return False


def _forward_ok():
    """adb forward 是否真的在（只看进程会误判）。

    adb server 自己重启过一次之后，所有 forward 记录会被清空，但 frida-server
    进程还活着。ensure_frida 旧实现只在函数开头建一次 forward，attach 阶段不会复查，
    结果 2026-12-14 19:59 那轮三次 attach 全报
    `unable to connect to remote frida-server`，dump 全废、起跑钮三次没出现、
    最后走 fallback am start → App 拿模拟器出厂点当首点 → 1,410.98 公里脏记录。
    """
    try:
        r = subprocess.run([ADB, "-s", SERIAL, "forward", "--list"],
                           capture_output=True, timeout=30)
        allf = (r.stdout or b"").decode("utf-8", "replace").strip()
    except Exception:
        return False
    return any(SERIAL in l and l.rstrip().endswith("tcp:%d tcp:27042" % FRIDA_PORT)
               for l in allf.splitlines())


def frida_forward():
    """重建本实例的 frida forward，并回读校验。"""
    try:
        subprocess.run([ADB, "-s", SERIAL, "forward", "--remove", "tcp:%d" % FRIDA_PORT],
                       capture_output=True, timeout=20)
    except Exception:
        pass
    try:
        subprocess.run([ADB, "-s", SERIAL, "forward", "tcp:%d" % FRIDA_PORT, "tcp:27042"],
                       capture_output=True, timeout=30)
    except Exception:
        pass
    return _forward_ok()


def ensure_frida():
    # frida-server 活着 + adb forward 在位（adb daemon 重启会清掉 forward）
    # 多开时每个实例各自 forward 到本机不同端口，避免两个 run_mm 抢同一个 27042
    if "frida-server" not in sh("ps -A | grep frida-server"):
        sh("nohup /data/local/tmp/frida-server > /data/local/tmp/frida.log 2>&1 &")
        time.sleep(2)
    if not _forward_ok():
        log("frida forward[%d] 缺失，重建" % FRIDA_PORT)
    frida_forward()
    # 进程在但连不上（adbd 重启过）时进程是僵尸状态：杀掉重起，否则整条一条龙
    # 会卡在「进运动页」白转好几分钟，最后报 rc=1 但看不出原因。
    if not _frida_alive():
        log("!! frida-server 无响应，重启它")
        sh("kill -9 $(pidof frida-server) 2>/dev/null")
        time.sleep(1.5)
        sh("rm -f /data/local/tmp/frida.log")
        sh("nohup /data/local/tmp/frida-server > /data/local/tmp/frida.log 2>&1 &")
        time.sleep(4)
        frida_forward()
        if _frida_alive():
            log("frida-server 已重启并可连")
        else:
            log("!! frida-server 重启后仍连不上，步数/海拔会缺失")
    # 过滤必须带上本实例的 serial，否则会把别的实例那行（如 16416 tcp:27043 tcp:27042）
    # 误判成本机的 forward —— 这是 D0 轮 vm0 frida 挂不上的直接原因。
    ok = _forward_ok()
    log("frida forward[%d]: %s" % (FRIDA_PORT, "ok" if ok else "MISSING"))
    return ok


def ensure_root():
    """克隆出来的实例 adbd 默认不是 root（uid=2000），
    `cmd location providers ...` 会抛
      java.lang.SecurityException: android from uid 2000 not allowed to perform MOCK_LOCATION
    所以每次跑之前必须先 adb root（实例 0 之前手动 root 过，克隆体没有）。"""
    try:
        out = sh("id")
        if "uid=0" in out:
            return True
        subprocess.run([ADB, "-s", SERIAL, "root"], capture_output=True, timeout=30)
        time.sleep(2.5)
        _reconnect()
        for _ in range(12):
            if "uid=0" in sh("id"):
                log("root ok")
                return True
            time.sleep(1.0)
        log("!! root 失败，当前 %s" % sh("id"))
    except Exception as e:
        log("!! root 异常 %s" % e)
    return False


START_LAT = 21.6581736
START_LON = 110.8267683


def _ensure_provider(name, sat=False, alt=True, spd=True, brg=True, acc="5"):
    out = sh("cmd location providers set-test-provider-enabled %s true" % name)
    if "IllegalArgumentException" in out or "not a test provider" in out or "Error" in out:
        flags = ""
        if sat:
            flags += " --requiresSatellite"
        if alt:
            flags += " --supportsAltitude"
        if spd:
            flags += " --supportsSpeed"
        if brg:
            flags += " --supportsBearing"
        sh("cmd location providers add-test-provider %s%s" % (name, flags))
        sh("cmd location providers set-test-provider-enabled %s true" % name)
    sh("cmd location providers set-test-provider-location %s --location %.7f,%.7f --accuracy %s"
       % (name, START_LAT, START_LON, acc))


def allow_mock_location():
    """Android 15 的 appops android:mock_location 默认是 deny。

    被 deny 时 test provider 一路灌坐标都成功（dumpsys 里 last location 每秒刷新），
    但 App 的 LocationManager 会把这些 Location 当「非授权 mock」丢掉，
    表现就是地图停在模拟器出厂点、跑步页一直「正在搜索…」、距离恒 0.00。
    必须给目标包单独 allow，并同步 secure.mock_location（旧 API 走后者判断）。
    """
    sh("appops set %s android:mock_location allow" % PKG)
    sh("settings put secure mock_location 1")
    out = sh("appops get %s android:mock_location" % PKG)
    if "allow" in out:
        log("mock_location 已放行 -> %s" % out.strip().splitlines()[0])
    else:
        log("!! mock_location 放行失败: %s" % out.strip()[:80])


def ensure_gps(lat=None, lon=None):
    # rebuild test providers and push the start point right away;
    # otherwise the app keeps the Nemu factory default (Jiaxing) as origin.
    # note: do NOT pass --requiresSatellite to gps, or the app hangs on searching.
    global START_LAT, START_LON
    if lat is not None:
        START_LAT, START_LON = lat, lon
    allow_mock_location()
    _ensure_provider("gps", sat=False, acc="5")
    _ensure_provider("network", sat=False, alt=False, spd=False, brg=False, acc="12")
    sh("cmd location providers remove-test-provider gps_test")
    last = [l.strip() for l in sh("dumpsys location | grep 'last location'").splitlines() if "gps " in l]
    log("gps mock ready -> %s" % (last[0] if last else "?"))


def app_pid():
    for line in sh("ps -A | grep 'com.huawei.health$'").splitlines():
        p = line.split()
        if len(p) > 1 and p[-1] == PKG:
            return int(p[1])
    return 0


OPEN_FH = []          # 防止 fh 被 GC 回收（子进程句柄继承后父进程不再需要，但留着便于排查）


def spawn(args, logfile, want_stdin=False):
    fh = open(logfile, "w", encoding="utf-8")
    env = dict(os.environ)
    env["FRIDA_DEV"] = "127.0.0.1:%d" % FRIDA_PORT
    env["PYTHONIOENCODING"] = "utf-8"
    kw = {}
    if want_stdin:
        kw["stdin"] = subprocess.PIPE
    p = subprocess.Popen(args, stdout=fh, stderr=subprocess.STDOUT, env=env,
                         creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0,
                         **kw)
    OPEN_FH.append(fh)
    try:
        with open(os.path.join(OUT, "_mm_spawn.log"), "a", encoding="utf-8") as d:
            d.write("[spawn] pid=%s rc=%s fh=%s log=%s args=%s\n" % (
                p.pid, p.poll(), fh.fileno(), os.path.basename(logfile), " ".join(str(x) for x in args[1:])))
    except Exception:
        pass
    return p, logfile


def wait_ready(logfile, need=('"k": "ready"',), limit=50):
    for _ in range(limit):
        time.sleep(0.5)
        try:
            txt = open(logfile, encoding="utf-8", errors="replace").read()
        except Exception:
            continue
        if all(n in txt for n in need):
            return True
        if "Traceback" in txt or "ProcessNotFound" in txt or "No such process" in txt:
            return False
    return False


def ensure_not_clone():
    """MuMu 克隆出来的实例会带 shared_prefs/is_clone.xml（is_clone=true + clone_user_id）。
    App 读到它就把自己当成「手机克隆/多开分身」，详情页会隐藏「平均步频/平均步幅/步数」三项，
    只剩公里/时间/热量/配速/速度/爬升。删掉该文件并重启 App 后三项立即恢复。
    这里做幂等处理：有就备份到 /data/local/tmp 再删，没有就跳过。
    """
    p = "/data/data/%s/shared_prefs/is_clone.xml" % PKG
    if "No such file" in sh("ls %s" % p) or "is_clone.xml" not in sh("ls %s" % p):
        return False
    sh("cp %s /data/local/tmp/is_clone.xml.bak_$(date +%%s)" % p)
    sh("rm -f %s" % p)
    if "is_clone.xml" in sh("ls %s" % p):
        log("!! is_clone.xml 删除失败")
        return False
    log("已移除 is_clone.xml（克隆标记会让详情页隐藏步频/步幅/步数）")
    return True


def clean_track_files():
    """删掉上一次遗留的轨迹缓存，避免两段轨迹被拼成一条。

    根因（R8K 那次 1,420.36 公里的由来）：脚本被打断时 App 没有落库，但
    files/motion_path2.txt 等缓存会留着上一段（那次 R7K 已经写了 344KB）。
    下一次起跑时 App 把这些点一起读进来，两段轨迹首尾相接 → 详情页显示
    1,420.36 公里 / 01:03:48 / 平均配速 --，并被 App 自己判成
    「本次运动数据出现异常，将不作为有效个人成绩」。

    必须在 App 被 force-stop 之后、重新拉起之前删，否则运行中的 App 会立刻
    把内容重新写回去。
    """
    names = ["motion_path2.txt", "motion_path2_back.txt", "motion_path_process.txt",
             "simplemotion.txt", "simplemotion_back.txt", "simplemotion_temp.txt",
             "track_point_data.txt"]
    base = "/data/data/%s/files/" % PKG
    left = []
    for n in names:
        p = base + n
        out = sh("ls -la %s 2>&1" % p)
        if "No such file" in out:
            continue
        sh("rm -f %s" % p)
        if "No such file" not in sh("ls -la %s 2>&1" % p):
            left.append(n)
    # tracktest/ 里是上一次会话的 gps.bin（按 startTime 命名）。留着不影响落库，
    # 但会一直堆下去（实测已堆到 15 个），顺手清掉。
    tt = base + "tracktest"
    if "No such file" not in sh("ls %s 2>&1" % tt):
        sh("rm -rf %s" % tt)
    if left:
        log("!! 轨迹缓存清理失败: %s" % ",".join(left))
    else:
        log("轨迹缓存已清空")


def launch_app():
    # App 冷启动后首页常弹 H5 活动页（H5ProWebViewActivity），会把 MainActivity 顶掉。
    # 所以这里以「进程存活」为准，顺手把 H5 广告页 back 掉。
    # 多开时主机内存吃紧（空闲常低于 1GB），App 冷启动会被拖到 40~70 秒甚至被 LMK 杀掉重来，
    # 所以 am start 要重试、超时放宽到 100 秒，并在最后兜底再拉一次。
    sh("am force-stop %s" % PKG)
    time.sleep(1.5)
    clean_track_files()
    deadline = time.time() + 100
    last_start = 0
    while time.time() < deadline:
        if time.time() - last_start > 22:
            sh("am start -n %s" % ACT_MAIN)
            last_start = time.time()
        time.sleep(1.0)
        pid = app_pid()
        if not pid:
            continue
        act = top_activity()
        if "H5ProWebView" in act or "WebViewActivity" in act or "Advert" in act:
            log("home obstacle = %s, back" % act)
            sh("input keyevent 4")
            time.sleep(1.5)
            continue
        if "MainActivity" in act:
            log("MainActivity ok, pid=%d" % pid)
            time.sleep(2.5)
            dismiss_popups("launchpop")
            return True
        if "GrantPermissions" in act or "permissioncontroller" in act:
            handle_permission_activity()
            time.sleep(1.5)
            continue
        log("wait MainActivity, act=%s" % act)
    pid = app_pid()
    log("!! launch_app 超时, pid=%d act=%s" % (pid, top_activity()))
    return pid > 0


def clear_stale_session():
    """丢弃上一次未结束的运动会话。
    根因（N0 变成 4.08km/22:06 的原因）：脚本被中途打断或 App 崩溃时，华为健康会保留
    「进行中」的会话；下次冷启动 am start 后 App 直接恢复到 TrackMainMapActivity 并继续计时，
    goto_track() 看到已在 TrackMainMap 就立刻返回 True → 新一段距离/时间叠加到旧会话上，
    详情页显示 4.08 公里 / 00:22:06（= 1.92km 10:46 + 2.16km 11:20 两段合并）。

    实测（2026-12-03）：长按停止键 TrackMainMap 会**直接结束并跳 TrackDetailActivity**，
    不弹确认框。所以旧版的 12 次「等弹窗」循环纯属空转（白等 104 秒），必须改成分支判定：
    - 跳 TrackDetail  → 已结束，退到首页把这条短记录留着也无妨 → 返回 True
    - 仍在 MainMap    → 可能卡在「距离过短」弹窗 / 无响应 → 点掉弹窗或重按一次
    - 试 3 轮仍不走   → am force-stop 冷启动兜底（会话不结束就不会落库）
    """
    act = top_activity()
    if "TrackMainMap" not in act:
        return False
    log("!! 发现未结束的旧会话（%s），先丢弃" % act)

    for rnd in range(3):
        tap(540, 1704, 1.5)          # 暂停
        longpress(675, 1707, 3400)   # 长按结束（正常态直接进详情页）
        time.sleep(2.5)
        for _ in range(4):
            act = top_activity()
            if "TrackMainMap" not in act:
                break
            xml = dump("stale_end")
            txt = ""
            if xml:
                try:
                    txt = open(xml, encoding="utf-8", errors="replace").read()
                except Exception:
                    txt = ""
            if "异常关闭" in txt or "受保护应用" in txt:
                tap(540, 1788, 2.0)
            elif "结束运动" in txt or "是否结束" in txt:
                tap(774, 1788, 2.0)          # 距离过短 → 不记录，直接丢弃
            elif "track_detail" in txt or "TrackDetail" in act:
                break
            else:
                break
            time.sleep(1.5)
        act = top_activity()
        if "TrackMainMap" not in act:
            break
        log("   旧会话仍在跑步页（第 %d 轮），重试" % (rnd + 1))

    act = top_activity()
    if "TrackMainMap" in act:
        # 兜底：会话都结束了还不走，说明界面已死，直接杀进程重来
        log("!! 旧会话清不掉，force-stop 冷启动")
        sh("am force-stop %s" % PKG)
        time.sleep(2.0)
        sh("am start -n %s" % ACT_MAIN)
        time.sleep(6.0)

    # 若停在详情页/历史页，退回首页，免得 goto_track 从错误页面开始点
    act = top_activity()
    if "TrackDetail" in act or "SportHistory" in act:
        for _ in range(3):
            sh("input keyevent 4")
            time.sleep(1.2)
            act = top_activity()
            if "MainActivity" in act:
                break
    log("旧会话清理后 -> %s" % top_activity())
    time.sleep(1.5)
    return True


def ui_nodes(name="ui", tries=2):
    """用 dumpsys 取当前界面节点（不 attach frida），返回 vdump 节点列表。

    为什么不用 frida：steps_direct.py 已经 attach 到同一个进程，两个 frida
    会话同时做 Java.choose 堆遍历会互相拖死 —— 实测每次 dump 卡满 20 秒
    （「界面(frida)第1次超时 / 第2次超时，退回 dumpsys」），一轮 5 次就是 100 秒，
    一条龙直接卡在 stage=进运动页，新任务全被 400 拒绝。
    dumpsys 只要 0.3 秒，且 ViewPager 离屏页已由 vdump 做横向绕回修正。
    """
    for _ in range(tries):
        try:
            vdump.top(adb=ADB, serial=SERIAL, outdir=OUT, name=name)
            path = os.path.join(OUT, "_%s.txt" % name)
            if os.path.getsize(path) > 2000:
                return vdump.parse(path)
        except Exception as e:
            log("   dumpsys 取界面失败: %s" % e)
        time.sleep(1.0)
    return []


def goto_sport_page():
    """运动 tab → 户外跑步子 tab。**必须在 mount(steps) 之前调用**。

    这段时间还没有第二个 frida 会话，所以这里可以用 dump(want_text=True)
    走 frida 拿真实文本（「户外跑步」子 tab 在 dumpsys 里没有 text，只能靠 frida）。
    起跑钮那一步交给 tap_start()，那里改用 dumpsys 按 resource-id 取，
    避免与 steps_direct 抢 Java.choose 堆遍历。
    """
    act = top_activity()
    if "TrackMainMap" in act:
        return True
    fixed = False
    for i in range(6):
        act = top_activity()
        if "TrackMainMap" in act:
            return True
        if "H5ProWebView" in act or "WebViewActivity" in act or "Advert" in act:
            log("home obstacle = %s, back" % act)
            sh("input keyevent 4")
            time.sleep(2.0)
            continue
        if "MainActivity" not in act:
            sh("input keyevent 4")
            time.sleep(2.0)
            continue
        # 1) 底部「运动」tab
        dismiss_popups("gt_pop")
        x0 = dump("gt0", timeout=12)
        if not x0 and not fixed:
            fixed = True
            repair_frida_link("进运动页拿不到界面文本")
            x0 = dump("gt0", timeout=15)
        p0 = find_node(x0, "com.huawei.health:id/content", "运动")
        if p0 is None:
            p0 = find_node(x0, "", "运动")
        if p0 is None:
            log("   运动 tab 文本未取到，按位置兜底 (324,1873)")
        _x, _y = p0 if p0 else (324, 1873)
        tap(_x, _y, 3.0)
        log("运动 tab -> %s" % (p0,))
        # 2) 顶栏子 tab「户外跑步」
        x1 = dump("gt1", timeout=12)
        p1 = find_node(x1, "", "户外跑步")
        if p1 is not None:
            tap(p1[0], p1[1], 3.0)
            log("户外跑步 tab -> %s" % (p1,))
        else:
            # 204,156 是实测的「户外跑步」子 tab 中心（frida dump 多轮复核），
            # 不是猜的：SlidingTabStrip 被横滚 -276，容器 x=36，36+312-276=72，
            # 该格宽度 336 → 中心 204。
            log("   户外跑步 tab 文本未取到，按位置兜底 (204,156)")
            tap(204, 156, 3.0)
        # 3) 确认运动页真的出来了（起跑钮在）
        if on_sport_page():
            return True
        log("   运动页未出现，重试（第 %d 轮）" % (i + 1))
        if i >= 3:
            # 多轮都进不去说明 App 状态已经乱了，冷启一次比继续盲点更稳
            log("   冷启动 App 再进运动页")
            sh("am force-stop %s" % PKG)
            time.sleep(2.0)
            sh("am start -n %s" % ACT_MAIN)
            time.sleep(8.0)
    return on_sport_page()


def on_sport_page():
    ns = ui_nodes("sp")
    n = vdump.find(ns, rid="section_img_sport_entrance_begin", minw=60, minh=60)
    return n is not None


def tap_start():
    """点橙色起跑圆钮并等 TrackMainMap。只用 dumpsys（不与 steps_direct 抢 frida）。"""
    for attempt in range(1, 4):
        # 起跑前可能弹「完善个人信息」/位置权限，先点掉
        if top_activity().endswith("MainActivity") or "permissioncontroller" in top_activity():
            dismiss_popups("sp_pop", deep=True)
        ns = ui_nodes("sp")
        n = vdump.find(ns, rid="section_img_sport_entrance_begin", minw=60, minh=60)
        if n is None:
            log("   起跑钮未出现（第 %d 次）" % attempt)
            time.sleep(2.0)
            continue
        x, y = vdump.center(n)
        tap(x, y, 5.0)
        log("起跑钮 -> (%d, %d)" % (x, y))
        act = top_activity()
        if "GrantPermissions" in act or "permissioncontroller" in act:
            time.sleep(1.5)
            handle_permission_activity()
        # 点完起跑后也可能弹出「完善个人信息」（首次授权后），再清一轮
        if "permissioncontroller" not in top_activity():
            dismiss_popups("sp_pop2", deep=True)
        end = time.time() + 45
        while time.time() < end and top_activity() not in ("",):
            act = top_activity()
            if "GrantPermissions" in act or "permissioncontroller" in act:
                handle_permission_activity()
                time.sleep(1.5)
                continue
            if "MainActivity" in act:
                # 还停在运动页：可能被「完善个人信息」挡住，清掉再等
                if not dismiss_popups("sp_pop3", deep=True):
                    time.sleep(1.0)
                else:
                    # 弹窗关掉后重新点一次起跑钮
                    ns2 = ui_nodes("sp")
                    n2 = vdump.find(ns2, rid="section_img_sport_entrance_begin", minw=60, minh=60)
                    if n2 is not None:
                        x2, y2 = vdump.center(n2)
                        tap(x2, y2, 2.5)
                        log("弹窗后重按起跑钮 -> (%d, %d)" % (x2, y2))
                continue
            break
        if "TrackMainMap" in act:
            log("in activity = " + act)
            return True
        log("   起跑后未进 TrackMainMap（act=%s），第 %d 次重试" % (act, attempt))
    return False


def end_sport(tag, on_saved=None, started_at=None):
    """结束本次运动并整理详情页。
    M0 的教训：App 在内存吃紧时会在结束瞬间弹「手机系统限制，本程序异常关闭」，
    旧版把它当成「结束运动」点了 (774,1788)，弹窗没消失、循环空转到超时，
    然后直接去历史页点第一条 → 拉到的是上一条旧记录，服务端汇总里看起来「成功」，
    实际这次跑没落库。现在：识别崩溃弹窗 → 关掉 → 重跑结束手势，最多 3 轮。

    on_saved：确认已进 TrackDetailActivity（记录已落库）之后、读详情文字之前回调。
    用来停掉 steps_direct —— 它在跑动期间每 60ms 写字段、每 10s 全堆扫描，
    而读详情文字要再起一个 frida 会话做 Java.choose，两个会话抢堆遍历会互相卡死
    （DT1/DT2/DT3 三次 detail 全空）。但也不能提前停：App 是在「结束运动」那一刻
    落库的，提前停会让 totalSteps 停在旧值，详情页「步频/步幅/步数」整块消失（DT4）。
    """
    def try_end_once():
        act = top_activity()
        if "AchieveReportDialog" in act:
            tap(954, 171, 2.5)
        time.sleep(1.5)
        tap(540, 1704, 2.0)          # 暂停
        longpress(675, 1707, 3400)   # 长按结束
        for _ in range(18):
            act = top_activity()
            if "AchieveReportDialog" in act:
                tap(954, 171, 2.5)
                continue
            if "TrackDetail" in act:
                return True
            if "TrackMainMap" in act:
                xml = dump(tag + "_endq")
                txt = ""
                if xml:
                    try:
                        txt = open(xml, encoding="utf-8", errors="replace").read()
                    except Exception:
                        txt = ""
                if "异常关闭" in txt or "受保护应用" in txt:
                    log("!! App 崩溃弹窗，关掉后重试结束")
                    tap(540, 1788, 3.0)   # dialog_one_btn = 「知道了」
                    time.sleep(2.5)
                    return False
                if "结束运动" in txt or "是否结束" in txt:
                    tap(774, 1788, 2.5)   # dialog_btn_positive
            time.sleep(2)
        return "TrackDetail" in top_activity()

    ok = False
    for r in range(1, 4):
        ok = try_end_once()
        log("结束第 %d 轮 -> %s" % (r, top_activity()))
        if ok:
            break
        # 崩溃后 App 可能已回到首页，需要重新点进跑步页才能再触发结束
        act = top_activity()
        if "TrackMainMap" not in act:
            log("!! 已离开跑步页(%s)，本次记录可能未保存" % act)
            break
        time.sleep(3.0)
    act = top_activity()
    log("post-dialog activity = " + act)
    from_history = False

    def valid_detail(path):
        """只接受有物理自洽指标、且属于本轮起跑时间的 TrackDetail 详情。"""
        if not path:
            return None
        m = parse_detail_metrics(path)
        if not m:
            return None
        txt = read_detail(path)
        if not txt or "平均步频" not in txt or "平均步幅" not in txt:
            # 首页也有非空文字；以前的 if out 会把「今日 1,438 步」误当详情。
            return None
        if started_at is not None:
            want = datetime.fromtimestamp(started_at)
            seen = False
            for y, mo, d, hh, mm in re.findall(
                    r"(20\d{2})年(\d{1,2})月(\d{1,2})日\s+(\d{1,2}):(\d{2})", txt):
                try:
                    if abs((datetime(int(y), int(mo), int(d), int(hh), int(mm)) - want).total_seconds()) <= 90:
                        seen = True
                        break
                except ValueError:
                    pass
            if not seen:
                log("!! 详情页时间戳不对应本轮记录，拒绝当作本次详情")
                return None
        return m

    def stop_injection():
        # 记录已落库，立即停 steps_direct；只保留 1.5s 给 frida 会话退出，
        # 不再做与抓详情无关的固定点击/等待（App 约 8s 后会开 SportResultActivity）。
        if on_saved:
            try:
                on_saved()
            except Exception as e:
                log("!! on_saved 回调失败 %s" % e)

    def history_latest():
        nonlocal from_history
        from_history = True
        sh("am start -n %s/com.huawei.ui.main.stories.history.SportHistoryActivity" % PKG)
        time.sleep(3.0)
        tap(540, 1057, 2.5)
        a = top_activity()
        log("from history -> " + a)
        if "TrackDetail" not in a:
            return False
        tap(756, 291, 0.8)  # 切到「详情」tab；这里只等渲染，不再固定睡 3 秒
        return True

    def read_detail_once():
        local = dump(tag + "_detail", timeout=25)
        if not local or not valid_detail(local):
            return ""
        return read_detail(local)

    out = ""
    detail_ok = False
    if ok:
        # saved 已由 TrackDetailActivity 实证。先停注入，再尽快抓本次详情；
        # 若页面已经被 App 自动切走，只允许凭已保存事实从历史最新条恢复，
        # 且必须通过指标+起跑时间双重校验，避免把上一条旧记录再写一次。
        stop_injection()
        a = top_activity()
        if "TrackDetail" in a:
            tap(756, 291, 0.8)
        else:
            log("!! 保存后页面已离开 TrackDetail(%s)，改从历史最新记录复核本次详情" % a)
            history_latest()
        for attempt in range(1, 4):
            out = read_detail_once()
            if out:
                detail_ok = True
                break
            a = top_activity()
            if "TrackDetail" not in a:
                log("!! 详情页再次被自动切走(%s)，从历史最新记录复核(第 %d 次)" % (a, attempt))
                history_latest()
            else:
                # 仍在详情 Activity：可能刚切到默认 tab 或指标尚未渲染，重切并重抓。
                tap(756, 291, 0.8)
                time.sleep(1.0)
        if detail_ok:
            print(out, flush=True)
        else:
            log("!! 本次已保存，但未抓到通过校验的本轮详情；拒绝写日统计")
    else:
        # 未实证落库：保留画面取证，但主流程 saved=False，绝不写日统计。
        stop_injection()
        if "TrackDetail" not in act:
            from_history = True
            sh("am start -n %s/com.huawei.ui.main.stories.history.SportHistoryActivity" % PKG)
            time.sleep(5)
            tap(540, 1057, 6.0)
            act = top_activity()
            log("from history -> " + act)
        if "TrackDetail" in act:
            tap(756, 291, 3.0)
        for _try in range(3):
            local = dump(tag + "_detail", timeout=25)
            if local:
                out = read_detail(local)
            if out:
                break
            time.sleep(3.0)
        if out:
            print(out, flush=True)
        else:
            log("!! 详情页文字抽取为空（界面 dump 未拿到 text）")
        if from_history:
            log("!! 注意：详情页来自历史列表，可能是上一条旧记录，未按本轮校验")
    shot(tag + ("_detail_unverified.png" if ok and not detail_ok else "_detail.png"))
    if ok and not detail_ok:
        # push_daystat 固定读取 _<tag>_detail.xml；改名留档，确保未校验画面无法进入日统计。
        bad = os.path.join(OUT, "_%s_detail.xml" % tag)
        if os.path.exists(bad):
            try:
                os.replace(bad, os.path.join(OUT, "_%s_detail_unverified.xml" % tag))
            except OSError as e:
                log("!! 留档未校验详情失败，删除以免误写日统计: %s" % e)
                try:
                    os.remove(bad)
                except OSError:
                    pass
    return ok


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dist", type=int, default=2000)
    ap.add_argument("--speed", type=float, default=11.0)
    ap.add_argument("--route", default="track_400")
    ap.add_argument("--stride", type=float, default=0.0,
                    help="步幅(米)。<=0 表示按速度自动反推（推荐，三项更自洽）")
    ap.add_argument("--tag", default="M")
    ap.add_argument("--amp", type=float, default=0.5)
    ap.add_argument("--ratio", type=float, default=0.95)
    ap.add_argument("--stop-at", type=float, default=0.0,
                    help="提前收尾距离(m)，0=按 --dist 跑满；用于分段/回归对照")
    ap.add_argument("--no-alt", action="store_true")
    ap.add_argument("--already-in", action="store_true")
    ap.add_argument("--vm", type=int, default=0, help="MuMu 实例序号（0/1/2...），自动决定 adb 端口/frida 端口/服务端口")
    a = ap.parse_args()
    if a.vm != VM:
        # --vm 在模块级已解析过（决定 SERIAL/SRV），这里只做一致性检查
        log("!! --vm %d 与模块解析 %d 不一致，请确认参数位置" % (a.vm, VM))
        return 1
    # 多开时给输出文件加前缀，两个实例不互相覆盖截图/日志
    if VM:
        a.tag = "v%d_%s" % (VM, a.tag)
    log("VM=%d serial=%s srv=%s frida=127.0.0.1:%d" % (VM, SERIAL, SRV, FRIDA_PORT))

    # App 自算距离 ≈ 注入距离 × ratio（弯道切角 + 慢速段被丢弃）。默认 0.93，可用 --ratio 覆盖
    inject = int(round(a.dist / a.ratio))

    ensure_root()
    ensure_gps()
    ensure_frida()

    # 关键顺序：必须先把起点灌进 provider，再让 App 打开跑步页。
    # 否则 App 记下的第一个点还是模拟器出厂坐标，整条轨迹画到别处、距离恒为 0。
    try:
        pr = api("/api/prime", {"lat": START_LAT, "lon": START_LON})
        log("prime -> %s" % json.dumps(pr, ensure_ascii=False)[:220])
    except Exception as e:
        log("!! prime 失败 %s" % e)

    ensure_not_clone()

    if not a.already_in:
        log("=== 启动 App ===")
        if not launch_app():
            shot(a.tag + "_fail.png")
            return 1

    pid = app_pid()
    log("app pid = %d" % pid)
    if not pid:
        return 1

    # 语义统一：--speed 表示「App 详情页要显示的平均速度」。
    # 因果链（F 轮实测）：服务端按 speed_inj 注入 inject=dist/ratio 米，用时 T=inject/speed_inj；
    # App 只记到 inject×ratio ≈ dist 米，所以 App 平均速度 = dist/T = speed_inj×ratio。
    # 于是要让显示值等于 a.speed，注入速度必须放大 1/ratio。
    speed_inj = a.speed / a.ratio
    # 三项自洽的唯一解（G1 实测：App 的「平均步频」直接显示 avgStepRate 字段，
    # 「平均步幅」= App 侧距离 / 步数）：
    #   步数 = dist / 步幅        → 步幅显示回我们要的值
    #   步频 = 速度 / 步幅 × 60    → 步频与速度、步幅不矛盾
    # 但真人不会为了凑公式去改变步频：11.6km/h 配 1.02m 步幅需要 190 步/分，太快了。
    # 所以 --stride <= 0 时按「速度→合理步频」反推步幅，让三项都落在真人区间。
    # 量程 4.0~20.0km/h 的对照（步频随速度上升但会饱和，步幅才是主要的增速来源）：
    #   4.0km/h → 156步/分 0.43m（快走）
    #   9.0km/h → 171步/分 0.88m（慢跑）
    #  11.2km/h → 178步/分 1.05m（中速）
    #  14.0km/h → 187步/分 1.25m（快跑）
    #  17.0km/h → 196步/分 1.44m（冲刺）
    #  20.0km/h → 200步/分 1.67m（极限）
    if a.stride <= 0:
        cad = int(round(158 + (a.speed - 5.0) * 3.2))
        cad = max(156, min(200, cad))
        a.stride = round(a.speed / 3.6 / (cad / 60.0), 3)
    else:
        cad = int(round(a.speed / 3.6 / a.stride * 60.0))
        cad = max(150, min(205, cad))
    steps = max(1, int(round(a.dist / a.stride)))
    log("显示速度=%.2fkm/h 注入速度=%.2f 步频=%d 步数=%d 步幅=%.3fm"
        % (a.speed, speed_inj, cad, steps, a.stride))
    a.speed = speed_inj

    jobs = []

    # frida 挂载必须可重试：App 冷启动后首页 H5 广告页可能把进程顶掉重启，
    # 刚取到的 pid 会立刻失效，attach 抛 frida.ProcessNotFoundError /
    # NotSupportedError: unable to write to process memory: No such process。
    # 旧实现只等一次就放弃 → 那条记录没有步数/海拔。这里每次失败都重新取 pid 再挂。
    def mount(kind, script, extra, logname, need, limit):
        fl = os.path.join(OUT, logname)
        for attempt in range(1, 4):
            cur = app_pid()
            if not cur:
                log("%s attach: App 不在，等 3s" % kind)
                time.sleep(3.0)
                continue
            if cur != pid:
                log("%s attach: pid %d -> %d（进程已重启）" % (kind, pid, cur))
            # attach 之前必须复查 forward + frida-server：App 冷启动/adb 自愈都会把
            # forward 清空（2026-12-14 19:59 实证：19:59:05 建好、19:59:37 就没了），
            # 只看 ensure_frida 开头那一次会漏，三次 attach 全报
            # `unable to connect to remote frida-server`，步数/海拔整轮丢失。
            if not _forward_ok() or not _frida_alive():
                log("%s attach: frida 链路断了（forward=%s），重建"
                    % (kind, "ok" if _forward_ok() else "missing"))
                frida_forward()
                if not _frida_alive():
                    sh("kill -9 $(pidof frida-server) 2>/dev/null")
                    time.sleep(1.5)
                    sh("nohup /data/local/tmp/frida-server > /data/local/tmp/frida.log 2>&1 &")
                    time.sleep(4)
                    frida_forward()
                if not _forward_ok() or not _frida_alive():
                    log("%s attach: frida 链路重建失败，本次 attach 放弃" % kind)
                    time.sleep(2.0)
                    continue
            p, _ = spawn([PY, script, str(cur)] + extra, fl)
            ok = wait_ready(fl, need=need, limit=limit)
            if ok:
                # ready 之后 App 又被重启（后台被强停/闪退）→ 这个会话挂在旧 pid 上已经废了，
                # 重新取 pid 再挂（实测：attach 到 14729，40 秒后 App 换成 16498，
                # 整轮步数/步频/步幅/爬升全丢）。
                now_pid = app_pid()
                if now_pid and now_pid != cur:
                    log("%s attach: pid %d ready 后已变成 %d，重挂" % (kind, cur, now_pid))
                    try:
                        p.kill()
                    except Exception:
                        pass
                    time.sleep(1.0)
                    continue
                log("%s attach ok=True (pid %d, try %d)" % (kind, cur, attempt))
                return (p, fl, cur)
            try:
                p.kill()
            except Exception:
                pass
            tail = ""
            try:
                raw = open(fl, encoding="utf-8", errors="replace").read()
                tail = " | ".join([l.strip() for l in raw.splitlines()[-2:]]) if raw.strip() else "空日志(load 未返回)"
            except Exception:
                tail = "读不到日志"
            # poll() 告诉你子进程是不是根本没起来（None=还活着但没输出，非 None=已退出）
            log("%s attach ok=False (pid %d, try %d, rc=%s) %s" % (kind, cur, attempt, p.poll(), tail[:160]))
            time.sleep(2.0)
        return None

    # 顺序（很关键，2026-12-04 改）：
    #   1) clear_stale_session()  旧会话清理 —— 此时还没挂 frida，dump 走 frida 不受干扰
    #   2) goto_sport_page()      运动 tab → 户外跑步（同上，dump 走 frida，0.5 秒）
    #   3) mount(steps)           挂 frida 写步数/海拔
    #   4) tap_start()            点起跑钮 —— 只用 dumpsys，绝不与 steps 抢堆遍历
    #   5) prime + /api/start     进页即开始计时，所以 4→5 必须紧凑
    # 旧顺序是把 mount 放在最前，之后所有 dump 都要和 steps_direct 抢 Java.choose，
    # 每次卡满 20 秒（「界面(frida)第1次超时 / 第2次超时，退回 dumpsys」），
    # 5 轮循环 = 100 秒，一条龙永远卡在 stage=进运动页 → WebUI 点开始报 400。
    if not a.already_in:
        log("=== 进运动页 ===")
        clear_stale_session()      # 先把上次没结束的会话丢掉，否则距离/时间会叠加
        if not goto_sport_page():
            log("!! 进运动页失败")
            shot(a.tag + "_fail.png")
            return 1

    # 步数与海拔合并进同一个 frida 会话（steps_direct.py --amp）。
    # 原因：同一个 spawn() 起 steps 能成功、起 alt_ab 却连第一行 python 都执行不到
    # （探针文件无新行、进程还活着、日志 0 字节），Windows 上多句柄子进程偶发卡死。
    # 合并后只 attach 一次，既省内存也不再受这个卡死影响。
    #
    # --after：只认这个毫秒之后创建的 MotionPathSimplify。
    # 不给这个下界时，steps_direct 会挑「内存里 startTime 最大的实例」——
    # attach 那一刻内存里全是历史记录（K1 挑中的是昨天 22:40 那条），
    # 于是步数全写到历史对象上，本次记录 totalSteps 仍是 0，详情页就不显示步频/步幅/步数。
    after_ms = int(time.time() * 1000) - 5000
    log("frida 只认 %d 之后创建的轨迹对象" % after_ms)
    cur_steps = {"job": None, "pid": 0}

    def _attach_steps(a_ms=None):
        # 步数与海拔合并进同一个 frida 会话（steps_direct.py --amp）。
        # 重挂时沿用最初的 after_ms（不能取 now-5000，否则本轮早已创建的对象会被排除）。
        if a_ms is None:
            a_ms = after_ms
        log("frida 只认 %d 之后创建的轨迹对象" % a_ms)
        j = mount("steps", STEPS, [str(steps), str(cad), "--stride", str(a.stride),
                                    "--amp", ("0" if a.no_alt else str(a.amp)),
                                    "--after", str(a_ms), "--rate"],
                  "sd_%s.log" % a.tag, ('"k": "ready"',), 90)
        if j:
            jobs.append(j)
            cur_steps["job"] = j
            cur_steps["pid"] = j[2]
            globals()["_STEPS_ATTACHED"] = True
        return j

    def _ensure_steps_alive(where):
        # App 在挂载后被强停/重启（实测：attach 14729，40 秒后换成 16498）→
        # 旧 frida 会话挂在死进程上，整轮步频/步幅/步数/爬升全丢。这里比对当前 pid，
        # 变了就杀掉旧会话按新进程重挂。
        cur = app_pid()
        if not cur:
            log("%s: App 不在，跳过重挂检查" % where)
            return
        if cur_steps["job"] is None:
            log("%s: steps 未挂上，补挂到 pid %d" % (where, cur))
            _attach_steps()
            return
        if cur != cur_steps["pid"]:
            log("!! %s: steps pid %d 已失效（当前 %d），重挂" % (where, cur_steps["pid"], cur))
            try:
                cur_steps["job"][0].kill()
            except Exception:
                pass
            time.sleep(0.5)
            _attach_steps()
        else:
            log("%s: steps pid %d 存活" % (where, cur))

    _attach_steps()

    if not a.already_in:
        # 起跑：dumpsys 取坐标（不与 frida 抢），进页后立刻 /api/prime + /api/start
        #
        # 这里绝对不能再退回 `am start .../TrackMainMapActivity`。
        # 2026-12-14 20:00 实证：那次 frida forward 失效 → dump 全废 → 找不到「运动」
        # tab 和起跑钮 → 走 am start 兜底直接开跑步页。App 没经过「运动→户外跑步」
        # 入口初始化，首点取 LocationManager 的 lastKnownLocation（模拟器出厂点），
        # 下一秒 mock 推到茂名，一分钟内算出 1410.98 公里，App 自己打 abnormalTrack=1。
        # 正确做法：重新走一遍进页流程（dump 链路此刻已恢复），实在起不来就干净退出。
        ok_start = tap_start()
        if not ok_start:
            log("!! 起跑钮未出现，重走进运动页（第 1 次）")
            sh("am force-stop %s" % PKG)
            time.sleep(2.0)
            sh("am start -n %s" % ACT_MAIN)
            time.sleep(5.0)
            if goto_sport_page():
                ok_start = tap_start()
        if not ok_start:
            log("!! 起跑失败，放弃本轮（不做 am start 兜底，避免模拟器出厂点脏轨迹）")
            shot(a.tag + "_fail.png")
            for p, *_ in jobs:
                try:
                    p.kill()
                except Exception:
                    pass
            return 1
        _ensure_steps_alive("起跑前")
        try:
            api("/api/prime", {"lat": START_LAT, "lon": START_LON})
        except Exception:
            pass

    log("=== 启动路线 ===")
    run_started_at = time.time()
    try:
        log("start -> " + json.dumps(api("/api/start", {"targetDistance": inject,
                                                       "speed": a.speed,
                                                       "routeType": a.route}),
                                     ensure_ascii=False)[:150])
    except Exception as e:
        log("!! start 失败 %s" % e)
        for p, *_ in jobs:
            p.kill()
        return 1

    log("=== 等跑完 ===")
    last, stall = -1, 0
    # 脏点哨兵：注入侧每 tick 只推 10~20 米，App 侧单次采样若报出
    # 远超物理可能的距离（2026-12-14 那轮一分钟 1410 公里），立刻中止，
    # 不再让这条会话被「结束运动」写进历史。
    prev_d = None
    prev_t = None
    dirty = False
    _beat = 0
    while True:
        st = status()
        p = st.get("progress", 0)
        d = st.get("elapsedDistance")
        t = st.get("elapsedTime")
        if p != last:
            log("progress %s%% dist=%sm t=%ss spd=%s" % (p, d, t, st.get("currentSpeed")))
            last, stall = p, 0
        else:
            stall += 1
        _beat += 1
        if _beat % 3 == 0:
            _ensure_steps_alive("跑动中")
        try:
            if d is not None and t is not None:
                if prev_d is not None and t > prev_t:
                    rate = (float(d) - float(prev_d)) / max(1.0, float(t) - float(prev_t))
                    if rate > 120.0:      # 120 m/s ≈ 432 km/h，远超任何跑步
                        log("!! 距离暴涨 %.0f m/s（dist %s->%s），判脏并中止本轮"
                            % (rate, prev_d, d))
                        dirty = True
                        break
                prev_d, prev_t = d, t
        except Exception:
            pass
        if not st.get("running") and p >= 100:
            break
        if a.stop_at > 0 and d is not None and float(d) >= a.stop_at:
            log("=== 到达提前收尾线 %.0fm（当前 %sm, %s%%），按正常流程保存 ==="
                % (a.stop_at, d, p))
            break
        if stall > 600:
            log("!! 卡住")
            break
        time.sleep(5)

    if dirty:
        # 立刻停注入，再用 App 自己的「结束」把这条脏会话关掉（不能留 TrackMainMap
        # 在前台一直计时），结束后不再读详情、直接返回失败码。
        log("=== 中止（脏点） ===")
        try:
            api("/api/stop", {})
        except Exception:
            pass
        for p, *_ in jobs:
            try:
                p.kill()
            except Exception:
                pass
        end_sport(a.tag + "_dirty")
        shot(a.tag + "_dirty.png")
        log("!! 本轮判为脏记录，未做详情校验；请到历史里删除这条")
        return 4

    log("=== 结束 ===")
    time.sleep(2)

    def _stop_steps():
        # 记录已落库 → 停掉 steps_direct，给读详情文字的 frida 会话让出堆遍历
        for p, *_ in jobs:
            try:
                p.kill()
            except Exception:
                pass
        time.sleep(1.5)

    saved = end_sport(a.tag, on_saved=_stop_steps, started_at=run_started_at)

    for p, *_ in jobs:
        p.kill()
    # 正常跑完由服务端进度到 100% 自停；分段/提前收尾时目标还没到，
    # 必须在这里主动停模拟，否则 App 已结束、服务端仍继续累计距离。
    try:
        api("/api/stop", {})
    except Exception as e:
        log("!! 停止模拟失败: %s" % e)

    # 记录落库后，把本次跑步的「步数 / 距离 / 活动热量 / 锻炼时长」写进 HiHealth
    # 每日统计（40002/40004/40003/47101），群组榜读的就是这几项。
    # 步数用增量累加（App 不会把注入步数记入 40002）；热量/距离/时长
    # 用只增不减（App 已自行记入，不能再加一次），详见 daystat_insert.py。
    stat_ok = False
    if saved:
        try:
            stat_ok = push_daystat(a.tag)
        except Exception as e:
            log("!! 写日统计失败 %s" % e)
    log("=== done ===")
    if not saved:
        return 3
    return 0 if stat_ok else 6


def _num(s):
    return float(str(s).replace(",", "").strip())


def parse_detail_metrics(xml):
    """从详情页 dump 里抽 步数/距离/活动热量/运动时间(秒)。"""
    txt = read_detail(xml)
    if not txt:
        return None
    t = [x.strip() for x in txt.split(" | ")]
    out = {}
    for i, v in enumerate(t):
        try:
            if v == "步数" and i + 1 < len(t):
                out["steps"] = int(_num(t[i + 1]))
            elif v == "活动热量" and i + 1 < len(t):
                out["kcal"] = _num(t[i + 1])
            elif v == "运动时间" and i + 1 < len(t):
                hh, mm, ss = (int(x) for x in t[i + 1].split(":"))
                out["dur_s"] = hh * 3600 + mm * 60 + ss
            elif v == "公里" and "dist_m" not in out and i >= 1:
                cand = t[i - 1]
                if re.match(r"^\d+(\.\d+)?$", cand):
                    out["dist_m"] = _num(cand) * 1000.0
        except Exception:
            pass
    need = ("steps", "dist_m", "kcal", "dur_s")
    if any(k not in out for k in need):
        # 距离可能因为页面结构没抓到，退回第一处 "X.XX | 公里" 样式
        m = re.search(r"\|\s*(\d+(?:\.\d+)?)\s*\|\s*公里\s*\|", txt)
        if m and "dist_m" not in out:
            out["dist_m"] = _num(m.group(1)) * 1000.0
    if any(k not in out for k in need):
        log("!! 详情页指标解析不全: %s" % out)
        return None
    return out


def push_daystat(tag):
    """把本次记录写入 HiHealth 每日统计并读回校验。"""
    xml = os.path.join(OUT, "_%s_detail.xml" % tag)
    m = parse_detail_metrics(xml)
    if not m:
        log("!! 无法从详情页取到指标，跳过日统计写入")
        return False
    cadence = m["steps"] / (m["dur_s"] / 60.0) if m["dur_s"] > 0 else 0.0
    stride_m = m["dist_m"] / m["steps"] if m["steps"] > 0 else 0.0
    # 110m/6000步 事故的哨兵：详情页里 steps 与本次真实时长/距离严重不自洽时，
    # 宁可让本轮以 rc=6 失败，也不把脏指标同步进日统计和群组。
    if (m["steps"] <= 0 or m["dist_m"] <= 0 or m["dur_s"] <= 0 or m["kcal"] <= 0
            or not (60 <= cadence <= 240) or not (0.35 <= stride_m <= 2.2)):
        log("!! 详情指标物理不自洽，拒绝写入日统计: steps=%d dist=%.0fm kcal=%.0f dur=%ds cad=%.1f stride=%.2fm"
            % (m["steps"], m["dist_m"], m["kcal"], m["dur_s"], cadence, stride_m))
        return False
    log("日统计写入: steps=%d dist=%.0fm kcal=%.0f dur=%ds"
        % (m["steps"], m["dist_m"], m["kcal"], m["dur_s"]))
    cmd = [PY, os.path.join(OUT, "daystat_insert.py"),
           str(m["steps"]), str(int(round(m["dist_m"]))),
           str(int(round(m["kcal"]))), str(m["dur_s"])]
    # 只对步数叠加：App 自己会把热量/距离/时长写进日统计，但不会把注入的
    # 步数写进 40002；四项全加会重复累计另外三项。
    cmd.append("--add-steps-only")
    env = dict(os.environ)
    env["ADB_SERIAL"] = SERIAL
    env["FRIDA_DEV"] = "127.0.0.1:%d" % FRIDA_PORT
    p = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace",
                       timeout=120, env=env)
    if p.stdout:
        print(p.stdout.strip(), flush=True)
    if p.returncode != 0:
        log("!! daystat_insert rc=%d %s" % (p.returncode, (p.stderr or "").strip()[-300:]))
        return False
    return True


if __name__ == "__main__":
    sys.exit(main())
