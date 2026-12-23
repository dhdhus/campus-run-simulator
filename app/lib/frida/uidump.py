# -*- coding: utf-8 -*-
"""uidump.py - 用 frida 直接遍历 App 的 View 树，输出与 uiautomator 兼容的 XML。

为什么不用 `uiautomator dump`：
  设备 /data/tombstones 里 32 个 crash 有 31 个 Cmdline 是 uiautomator，
  它每次退出都在 __cxa_finalize 里 SIGSEGV。一场长跑要起几十个 uiautomator，
  最终把 zygote64 拖到 "Failed to reach single-threaded state" SIGABRT，
  system_server 重启 → 整机软重启 → 会话丢失（CHK2K 就是这么挂的）。
  frida 走已 attach 的进程，遍历 View 树只是读内存，不新开 Java 进程。

输出 XML 节点属性与 uiautomator 一致（class / resource-id / text / bounds），
run_mm.py 里的 find_node() / read_detail() 可以原样复用。

用法: python uidump.py <pid> <out.xml> [--dev 127.0.0.1:27042]
退出码: 0 成功，1 失败
"""
import json
import os
import sys
import threading
import time

try:
    import frida
except ImportError:
    print("ERR frida not installed", flush=True)
    sys.exit(1)


def _die(code):
    """强制退出，绕过 atexit / frida 析构。

    frida 的 session.detach() 在目标进程很忙（跑动中 steps_direct 每 60ms 写字段、
    每 10s 做 Java.choose 全堆扫描）时会一直阻塞；CPython 正常退出还要等
    非 daemon 线程和 frida 的析构，于是进程卡到 subprocess 超时被 kill，
    调用方就拿到「uidump 超时」——哪怕 XML 其实已经写好了。
    这里写完文件直接 _exit，超时问题从根上消失。
    """
    try:
        sys.stdout.flush()
        sys.stderr.flush()
    except Exception:
        pass
    os._exit(code)

JS = r"""
Java.perform(function () {
  var out = [];
  var Rect = null, TextView = null, ViewGroup = null;
  try { Rect = Java.use('android.graphics.Rect'); } catch (e) {}
  try { TextView = Java.use('android.widget.TextView'); } catch (e) {}
  try { ViewGroup = Java.use('android.view.ViewGroup'); } catch (e) {}

  // getResourceName() 每次都是 binder 到 PackageManager，767 个节点要 767 次，
  // App 忙的时候这一步就能卡几十秒（APIV 那次就是卡在这里超时）。
  // 同一个 id 只会解析一次，并且直接读 id 的高位算包内 id，缓存命中率极高。
  var idCache = {};
  var resObj = null;

  function ridOf(v) {
    var id = -1;
    try { id = v.getId(); } catch (e) { return ''; }
    if (id === -1) return '';
    if (idCache[id] !== undefined) return idCache[id];
    var name = '';
    try {
      if (resObj === null) resObj = v.getResources();
      var nm = resObj.getResourceName(id);
      var i = nm.indexOf(':id/');
      name = i >= 0 ? nm.substring(i + 4) : nm;
    } catch (e) { name = ''; }
    idCache[id] = name;
    return name;
  }

  function vis(v) {
    try { return v.getVisibility() === 0; } catch (e) { return true; }
  }

  function walk(v, depth) {
    if (v === null || depth > 60) return;
    var isVis = vis(v);
    var l = 0, t = 0, r = 0, b = 0;
    try {
      var rect = Rect.$new();
      v.getBoundsOnScreen(rect);
      l = rect.left.value; t = rect.top.value; r = rect.right.value; b = rect.bottom.value;
    } catch (e) {}
    if (isVis && r > l && b > t) {
      var cls = '', tx = '';
      try { cls = v.getClass().getName(); } catch (e) {}
      try {
        if (TextView !== null && TextView.class.isInstance(v)) {
          var cs = Java.cast(v, TextView).getText();
          if (cs !== null) tx = cs.toString();
        }
      } catch (e) {}
      out.push({ c: cls, id: ridOf(v), tx: tx, b: [l, t, r, b] });
    }
    if (l > 2000 || t > 2000) return;   // 已经滚出屏幕的容器不必再往下走
    if (ViewGroup !== null) {
      var g = null;
      try { g = Java.cast(v, ViewGroup); } catch (e) { g = null; }
      if (g !== null) {
        var n = 0;
        try { n = g.getChildCount(); } catch (e) { n = 0; }
        for (var i = 0; i < n; i++) {
          var ch = null;
          try { ch = g.getChildAt(i); } catch (e) { ch = null; }
          if (ch !== null) walk(ch, depth + 1);
        }
      }
    }
  }

  function handleDecor(dv, tag) {
    if (dv === null) return;
    // 只取真正显示在前台的那一层：退到后台的 Activity（MainActivity 的运动/我的 tab）
    // 和隐藏的 Dialog 一律跳过，否则详情页文本里会混进「累计跑步 81.72」「我的订单」这类噪声。
    try { if (!dv.isShown()) return; } catch (e) {}
    try { if (dv.getWindowVisibility() !== 0) return; } catch (e) {}
    try { walk(dv, 0); } catch (e) { send({ err: '' + e, tag: tag }); }
  }

  try {
    Java.choose('android.app.Activity', {
      onMatch: function (a) {
        try {
          if (a.isFinishing()) return;
          handleDecor(a.getWindow().getDecorView(), 'act');
        } catch (e) {}
      },
      onComplete: function () {}
    });
  } catch (e) { send({ err: 'choose act: ' + e }); }

  if (!__SKIP_DIALOG__) {
    try {
      Java.choose('android.app.Dialog', {
        onMatch: function (d) {
          try {
            if (!d.isShowing()) return;
            handleDecor(d.getWindow().getDecorView(), 'dlg');
          } catch (e) {}
        },
        onComplete: function () {}
      });
    } catch (e) { send({ err: 'choose dlg: ' + e }); }
  }

  send({ nodes: out });
});
"""


def main():
    if len(sys.argv) < 3:
        print("usage: uidump.py <pid> <out.xml> [--dev HOST:PORT]", flush=True)
        return 1
    pid = int(sys.argv[1])
    out = sys.argv[2]
    dev = os.environ.get("FRIDA_DEV") or "127.0.0.1:27042"
    skip_dialog = False
    for i, a in enumerate(sys.argv):
        if a == "--dev" and i + 1 < len(sys.argv):
            dev = sys.argv[i + 1]
        if a == "--no-dialog":
            skip_dialog = True

    try:
        devobj = frida.get_device_manager().add_remote_device(dev)
        session = devobj.attach(pid)
    except Exception as e:
        print("ERR attach: %s" % e, flush=True)
        return 1

    state = {"nodes": None, "err": None}

    def on_msg(m, data):
        if m.get("type") == "send":
            pl = m.get("payload") or {}
            if "nodes" in pl:
                state["nodes"] = pl["nodes"]
            elif "err" in pl:
                state["err"] = pl["err"]
        elif m.get("type") == "error":
            state["err"] = m.get("description")

    script = session.create_script(
        JS.replace("__SKIP_DIALOG__", "true" if skip_dialog else "false"))
    script.on("message", on_msg)
    try:
        script.load()
    except Exception as e:
        print("ERR load: %s" % e, flush=True)
        try:
            session.detach()
        except Exception:
            pass
        return 1

    for _ in range(80):
        if state["nodes"] is not None:
            break
        time.sleep(0.1)

    # detach 放到后台线程：目标进程忙的时候它会卡住，不能让它挡住出结果
    def _detach():
        try:
            session.detach()
        except Exception:
            pass
    threading.Thread(target=_detach, daemon=True).start()

    nodes = state["nodes"]
    if nodes is None:
        print("ERR no nodes (%s)" % (state["err"] or "timeout"), flush=True)
        return 1

    lines = ['<?xml version="1.0" encoding="UTF-8"?>', "<hierarchy>"]
    for n in nodes:
        l, t, r, b = n["b"]
        attrs = 'class="%s" bounds="[%d,%d][%d,%d]"' % (n["c"], l, t, r, b)
        if n.get("id"):
            attrs += ' resource-id="com.huawei.health:id/%s"' % n["id"]
        if n.get("tx"):
            tx = n["tx"].replace("&", "&amp;").replace('"', "&quot;").replace("<", "&lt;")
            attrs += ' text="%s"' % tx
        lines.append("  <node %s />" % attrs)
    lines.append("</hierarchy>")
    tmp = out + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        f.write("\n".join(lines))
    os.replace(tmp, out)      # 原子替换：调用方不会读到写一半的文件
    print("OK nodes=%d -> %s" % (len(nodes), out), flush=True)
    _die(0)


if __name__ == "__main__":
    try:
        rc = main()
    except SystemExit as e:
        _die(e.code if isinstance(e.code, int) else 1)
    _die(rc if isinstance(rc, int) else 1)
