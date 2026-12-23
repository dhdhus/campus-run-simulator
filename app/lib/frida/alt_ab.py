# -*- coding: utf-8 -*-
"""alt_ab.py <pid> [--amp 1.0] [--dry]

根因定位完成：
  海拔 = 44330 * (1 - (P_cur / P_ref)^0.1903)
  实测 P_cur（气压传感器 ev.values[0]）恒 1013.25 hPa
  实测 P_ref（TrackAltitudeMgr 字段 a）恒 1023.0
  → 44330*(1-(1013.25/1023)^0.1903) = 80.71163965840724  ← 与 HiTrack tp=alt 完全一致

所以真正的可写旋钮是 TrackAltitudeMgr.a。1 hPa 约 8.2 m。
坑：TrackAltitudeMgr 同时有字段 a..o 和同名方法 a()..n()，`o.a.value` 会解析成方法返回 undefined，
     必须用 getDeclaredField('a').setDouble(instance, v)。
"""
import sys, json, time, os

# 自举探针：python 进程一启动就落一行到独立文件（不依赖父进程给的 stdout 重定向）。
# 用来区分「phpn 没起来 / 卡在 import frida / 卡在 add_remote_device」三态：
# 一条龙里出现过日志恒 0 字节且进程还活着的情况，光看 stdout 无法定位。
try:
    _BOOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "_ab_boot.log")
    with open(_BOOT, "a", encoding="utf-8") as _f:
        _f.write("[boot] pid=%s argv=%s t=%.3f\n" % (
            os.getpid(), " ".join(sys.argv[1:]), time.time()))
except Exception:
    pass

import frida

try:
    with open(_BOOT, "a", encoding="utf-8") as _f:
        _f.write("[frida-imported] pid=%s\n" % os.getpid())
except Exception:
    pass

# 多开：每实例的 frida-server 经 adb forward 映射到本机不同端口
DEV = os.environ.get('FRIDA_DEV') or '127.0.0.1:27042'
PID = int(sys.argv[1])
AMP = 1.0
DRY = False
EVERY = 200
for i, a in enumerate(sys.argv):
    if a == '--amp': AMP = float(sys.argv[i + 1])
    if a == '--dry': DRY = True
    if a == '--every': EVERY = int(sys.argv[i + 1])

JS = r'''
var AMP = __AMP__, DRY = __DRY__, EVERY = __EVERY__;
function note(o){ send(o); }
var t0 = Date.now(), round = 0, nSet = 0, nInst = 0, shown = 0, base0 = null;
// 有效气压基线区间。坑：TrackAltitudeMgr 存在多个实例，其中部分未被 App 初始化，
// 字段 a(P_ref) 读出来是 -1（哨兵）。旧版按"第一个读到的值"定 base0，
// vm1 上恰好拿到 -1 → 之后一直写 -1±0.35 hPa → 海拔恒定、爬升落成 0.0 米。
// 现在只接受 (100,1100) 内的基线，并优先取最大者。
function baseOK(v){ return v !== null && v !== undefined && v > 100 && v < 1100; }

function wave(){
  var t = (Date.now() - t0) / 1000.0;
  // 慢周期为主：操场跑步的海拔起伏来自跑道高差，不是气压抖动。
  // 周期越短、振幅越大，App 侧"累计爬升"会累加成几十米（曾经 69.7m）。
  // 现在最长周期 600s > 一次 2km 的时长，叠加项也拉长，正增量次数被压到最少。
  return AMP * Math.sin(2 * Math.PI * t / 600.0)
       + AMP * 0.25 * Math.sin(2 * Math.PI * t / 280.0 + 1.3)
       + AMP * 0.07 * Math.sin(2 * Math.PI * t / 140.0 + 0.6);
}

Java.perform(function(){
  var F = null, U = null;
  Java.enumerateClassLoadersSync().forEach(function(ld, i){
    if (F) return;
    try { ld.loadClass('com.huawei.healthcloud.plugintrack.manager.TrackAltitudeMgr');
          F = Java.ClassFactory.get(ld); U = F.use('com.huawei.healthcloud.plugintrack.manager.TrackAltitudeMgr');
          note({k:'ld', li:i}); } catch(e){}
  });
  if (!F) { note({k:'noLoader'}); return; }

  var FLD = null;
  try { FLD = U.class.getDeclaredField('a'); FLD.setAccessible(true); note({k:'fld', ok:true, t:''+FLD.getType()}); note({k:'ready'}); }
  catch(e){ note({k:'fldErr', e:''+e}); return; }

  var arr = [];
  var nSweep = 0, MAX_SWEEP = 6;
  // 写入与扫描彻底解耦：write 高频（100ms）保证 5s 采样窗内波形连续。
  // 关键教训：F.choose 是同步堆遍历，反复调用会把 frida JS 线程永久堵死
  //（实测 ab1 撑到 135s、ab2 撑到 230s、ab3 撑到 90s 后连 stat 定时器都不再触发），
  // 所以只在前 30 秒扫 6 次拿到实例，之后纯写不再扫。
  function work(){
    round++;
    var w = wave();
    var alive = 0;
    for (var i = arr.length - 1; i >= 0; i--) {
      var o = arr[i], cur = null;
      try { cur = FLD.getDouble(o); } catch(e){ arr.splice(i,1); continue; }
      if (cur === null || cur === undefined) { arr.splice(i,1); continue; }
      if (!baseOK(cur) && base0 === null) { arr.splice(i,1); continue; }
      if (base0 !== null && (cur < base0 - 60 || cur > base0 + 60)) { arr.splice(i,1); continue; }
      alive++;
      if (base0 === null) { base0 = cur; note({k:'base', v:cur}); }
      if (DRY) { if (shown++ < 4) note({k:'cur', i:i, v:cur, w:w}); continue; }
      try { FLD.setDouble(o, base0 + w); nSet++; }
      catch(e){ if (shown++ < 5) note({k:'sErr', e:''+e}); }
    }
    if (alive !== nInst) { nInst = alive; note({k:'inst', n:alive}); }
  }

  function sweep(){
    if (nSweep >= MAX_SWEEP) return;
    nSweep++;
    var tmp = [];
    try {
      F.choose('com.huawei.healthcloud.plugintrack.manager.TrackAltitudeMgr', {
        onMatch: function(o){ if (tmp.length < 8) tmp.push(o); },
        onComplete: function(){
          if (tmp.length) { arr = tmp; nInst = arr.length; note({k:'sweep', n:arr.length, s:nSweep}); }
        }
      });
    } catch(e){ if (shown++ < 2) note({k:'chooseErr', e:''+e}); }
  }

  setInterval(work, 100);
  // 一条龙先挂 frida 再进跑步页，TrackAltitudeMgr 实例通常要 15~45 秒后才被 App 建出来，
  // 所以扫描窗口必须覆盖到进页之后；次数仍是 6 次（choose 是同步堆遍历，多了会堵死 JS 线程）。
  [2000, 6000, 12000, 25000, 50000, 90000].forEach(function(ms){ setTimeout(sweep, ms); });
  setInterval(function(){
    note({k:'stat', r:round, inst:nInst, w:nSet, t:Math.round((Date.now()-t0)/1000)});
  }, 5000);
});
'''
JS = JS.replace('__AMP__', repr(AMP)).replace('__DRY__', 'true' if DRY else 'false').replace('__EVERY__', str(EVERY))


def on_message(m, d):
    if m.get('type') == 'send':
        print(json.dumps(m.get('payload'), ensure_ascii=False)[:500], flush=True)
    else:
        print('[ERR]', json.dumps(m, ensure_ascii=False)[:300], flush=True)


dev = frida.get_device_manager().add_remote_device(DEV)
# 先落一行，方便区分「python 没起来」和「卡在 attach/load」
print('[..] alt_ab start pid=%d dev=%s amp=%.2f' % (PID, DEV, AMP), flush=True)
sc = dev.attach(PID).create_script(JS)
sc.on('message', on_message)
sc.load()
print('[+] alt_ab pid=%d amp=%.2f dry=%s' % (PID, AMP, DRY), flush=True)
# 就绪信号必须在 load 成功这一刻发，不能等 sweep 命中 TrackAltitudeMgr 实例：
# 一条龙是在「还没进跑步页、App 停在首页」时就挂 frida 的，此时 App 里根本
# 没有 TrackAltitudeMgr 实例，JS 里那个 ready 要等到开跑后才出得来 →
# 主控 wait_ready 必然 50 秒超时把 alt 判失败（这就是爬升一直 0.0 米的根因）。
print('{"k": "ready"}', flush=True)
while True:
    time.sleep(15)
    print('[.] alive', flush=True)
