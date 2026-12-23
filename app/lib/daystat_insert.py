# -*- coding: utf-8 -*-
"""把一次跑步的结果写进华为运动健康的「每日统计」（群组榜的数据来源）。

用法:
   daystat_insert.py <steps> <dist_m> <active_kcal> <dur_s> [--add | --add-steps-only] [--pid N]
  daystat_insert.py --read           只读回今日四项

写的是 HiHealth 日统计类型（每日一条，start=end=当天 00:00 Asia/Shanghai）：
  40002 步数
  40003 活动热量（千卡 x1000，实测 183 千卡 -> 183038）
  40004 距离（米）
  47101 锻炼时长（分钟）

语义（2026-12-17 实测）：
  - 日统计是「只增不减」的：同一天写入比现值小的数会被静默忽略（code 0 但值不变）。
  - 所以默认按「本次跑步的记录值」绝对写入：仅当比现值大才写；
  - --add 表示四项都把本次数值加到现值上（兼容旧用法）。
  - --add-steps-only 只把步数 40002 加到现值上；其余三项按
    max(现值, 本次记录值) 只增不减。实测 App 自己会把本次的
    热量/距离/时长写进日统计，但不会把注入的步数写进 40002，
    因此一键跑步流程必须用这个模式：全加会把另外三项重复累计。
写完立刻读回复验，四项都对才返回 0。
"""
import os, sys, time, json, subprocess

sys.stdout.reconfigure(encoding='utf-8')
APP_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ADB = os.environ.get('CAMPUS_ADB') or os.path.join(APP_DIR, 'runtime', 'adb.exe')
SER = os.environ.get('ADB_SERIAL') or '127.0.0.1:16384'
FRIDA = os.environ.get('FRIDA_DEV') or '127.0.0.1:27042'
PKG = 'com.huawei.health'

import frida


def sh(c, t=30):
    return subprocess.run([ADB, '-s', SER, 'shell', c], capture_output=True, text=True, timeout=t).stdout.strip()


def day_bounds():
    now = int(time.time())
    day = (now + 8 * 3600) // 86400 * 86400 - 8 * 3600
    return day * 1000


def get_pid():
    out = sh('pidof %s' % PKG)
    p = out.split()
    return int(p[0]) if p else 0


JS = r"""
function rd(api, RD, RL, SA, JL, HD, types, s, tag){
  var L = Java.registerClass({name:'com.dsh.daystat.R'+tag+Date.now(), implements:[RL], methods:{
    onResult:function(obj,code,cnt){
      try{
        var out=[]; var sa=Java.cast(obj,SA);
        for(var i=0;i<sa.size();i++){
          var k=sa.keyAt(i); var lst=Java.cast(sa.valueAt(i),JL);
          for(var j=0;j<lst.size();j++){
            var d=Java.cast(lst.get(j),HD);
            out.push({tp:d.getType(), v:d.getValue(), s:d.getStartTime()});
          }
        }
        send({k:'rd', tag:tag, code:code, cnt:cnt, o:out});
      }catch(err){ send({k:'rdErr', tag:tag, e:''+err}); }
    },
    onResultIntent:function(){}
  }});
  var o = RD.$new();
  o.setType(Java.array('int', types));
  o.setTimeInterval(s, s + 86399000);
  o.setCount(80);
  o.setReadType(0);
  api.readHiHealthData(o, L.$new());
}
Java.perform(function(){
  var ctx = Java.use('android.app.ActivityThread').currentApplication().getApplicationContext();
  var api = Java.use('com.huawei.hihealth.api.HiHealthNativeApi').c(ctx);
  var HD = Java.use('com.huawei.hihealth.HiHealthData');
  var RD = Java.use('com.huawei.hihealth.HiDataReadOption');
  var OPT = Java.use('com.huawei.hihealth.HiDataInsertOption');
  var OL = Java.use('com.huawei.hihealth.data.listener.HiDataOperateListener');
  var RL = Java.use('com.huawei.hihealth.data.listener.HiDataReadResultListener');
  var CL = Java.use('com.huawei.hihealth.data.listener.HiDataClientListener');
  var SA = Java.use('android.util.SparseArray');
  var JL = Java.use('java.util.List');
  var TYPES = [40002, 40003, 40004, 47101];
  var S = __S__;
  var WANT = __WANT__;
  var ADD_T = __ADD_TYPES__;
  // 设备 UUID 随实例/快照而变，不能写死成某一台实例的值；从当前
  // HiHealth 客户端取，否则新账号缺 40002 行时 insert 返回 code 10。
  var DEV_UUID = '';
  var cur = {};
  var curL = Java.registerClass({name:'com.dsh.daystat.C'+Date.now(), implements:[RL], methods:{
    onResult:function(obj, code, cnt){
      try{
        var sa = Java.cast(obj, SA);
        for(var i=0;i<sa.size();i++){
          var k = sa.keyAt(i); var lst = Java.cast(sa.valueAt(i), JL);
          for(var j=0;j<lst.size();j++){ var d = Java.cast(lst.get(j), HD); cur[d.getType()] = d.getValue(); }
        }
      }catch(e){}
      send({k:'cur', o:cur});
      start();
    },
    onResultIntent:function(){}
  }});
  function readCur(){
    var o = RD.$new();
    o.setType(Java.array('int', TYPES));
    o.setTimeInterval(S, S + 86399000);
    o.setCount(80);
    o.setReadType(0);
    api.readHiHealthData(o, curL.$new());
  }
  function ins(tp, val){
    var d = HD.$new();
    d.setType(tp); d.setStartTime(S); d.setEndTime(S); d.setValue(val);
    d.setTimeZone('Asia/Shanghai'); d.setOwnerId(2);
    d.setDeviceUuid(DEV_UUID); d.setAppId(1);
    var o = OPT.$new(); o.addData(d); o.setPackageName('com.huawei.health');
    var L = Java.registerClass({name:'com.dsh.daystat.W'+tp+Date.now(), implements:[OL], methods:{
      onResult:function(code, obj){ send({k:'ins', tp:tp, v:val, code:code}); }
    }});
    api.insertHiHealthData(o, L.$new());
  }
  var plan = [];
  function start(){
    for (var i=0;i<TYPES.length;i++){
      var tp = TYPES[i];
      var want = WANT[''+tp];
      if (want === undefined) continue;
      var cv = cur[''+tp], target = want;
      if (ADD_T.indexOf(tp) >= 0 && cv !== undefined) target = Math.round(Number(cv) + Number(want));
      else if (cv !== undefined) target = Math.max(Math.round(Number(cv)), Math.round(Number(want)));
      if (cv !== undefined && Number(cv) >= Number(target)) {
        send({k:'skip', tp:tp, cur:cv, want:target}); continue;
      }
      plan.push([tp, Math.round(target)]);
    }
    step();
  }
  var i = 0;
  function step(){
    if (i >= plan.length){ setTimeout(function(){ rd(api, RD, RL, SA, JL, HD, TYPES, S, 'final'); }, 2500); return; }
    var it = plan[i++];
    send({k:'step', tp:it[0], v:it[1]});
    ins(it[0], it[1]);
    // 写完步数后 App 会用步数联动重算 40003(热量)/40004(距离)，
    // 等它重算完再写显式的热量/距离，否则会被覆盖。
    setTimeout(step, it[0] === 40002 ? 6000 : 2000);
  }
  // 先异步取本机 HiHealth 客户端的设备 UUID，再开始预读和写入。
  try {
    var C = Java.registerClass({name:'com.dsh.daystat.Cli'+Date.now(), implements:[CL], methods:{
      onResult:function(list){
        try{
          if (!list || list.size() < 1) throw new Error('empty client list');
          var cli = list.get(0);
          var ms = cli.getClass().getMethods();
          for (var i = 0; i < ms.length; i++) {
            if (ms[i].getName() === 'getDeviceUuid' && ms[i].getParameterTypes().length === 0) {
              var v = ms[i].invoke(cli, []);
              DEV_UUID = (v === null) ? '' : ('' + v);
              break;
            }
          }
          if (!DEV_UUID || DEV_UUID === 'null' || DEV_UUID === '0') {
            throw new Error('invalid deviceUuid=' + DEV_UUID);
          }
          send({k:'client', dev:DEV_UUID});
          setTimeout(readCur, 300);
        }catch(err){ send({k:'clientErr', e:'' + err}); }
      }
    }});
    api.fetchPhoneDataClient(C.$new());
  } catch(err){ send({k:'clientErr', e:'' + err}); }
});
"""


def run_js(js, pid, wait=16):
    dev = frida.get_device_manager().add_remote_device(FRIDA)
    sess = dev.attach(pid)
    sc = sess.create_script(js)
    msgs = []

    def on_msg(m, d):
        pl = m.get('payload', m)
        msgs.append(pl)
        print(json.dumps(pl, ensure_ascii=False), flush=True)

    sc.on('message', on_msg)
    sc.load()
    time.sleep(wait)
    try:
        sess.detach()
    except Exception:
        pass
    return msgs


def make_js(day_start, want, add=False, add_types=None):
    if add_types is None:
        add_types = sorted(want.keys()) if add is True else (list(add) if add else [])
    js = JS.replace('__S__', str(day_start)).replace('__WANT__', json.dumps(want)).replace('__ADD_TYPES__', json.dumps(add_types))
    return js


def read_today(pid=None, wait=7):
    pid = pid or get_pid()
    s = day_bounds()
    msgs = run_js(make_js(s, {}, False), pid, wait=wait)
    for m in msgs:
        if m.get('k') == 'rd' and m.get('tag') == 'final':
            return {d['tp']: d['v'] for d in m.get('o', [])}
    return {}


def write_today(steps, dist_m, kcal, dur_s, add=False, pid=None, add_types=None):
    s = day_bounds()
    pid = pid or get_pid()
    if not pid:
        print('!! App 未运行')
        return 2
    # 47101 单位是分钟：dur_s 传秒，这里折算
    want = {40002: int(round(steps)), 40003: int(round(kcal * 1000)),
            40004: int(round(dist_m)), 47101: int(round(float(dur_s) / 60.0))}
    if add_types is None:
        add_types = sorted(want.keys()) if add is True else (list(add) if add else [])
    add_types = sorted(int(x) for x in add_types)
    print('[daystat] pid=%d day=%d want=%s add_types=%s' % (pid, s, want, add_types), flush=True)
    msgs = run_js(make_js(s, want, add, add_types), pid, wait=18)
    final = None
    initial = None
    for m in msgs:
        if m.get('k') == 'cur' and initial is None:
            try:
                initial = {int(k): v for k, v in (m.get('o') or {}).items()}
            except Exception:
                initial = {}
        if m.get('k') == 'rd' and m.get('tag') == 'final':
            final = m.get('o', [])
    if final is None or initial is None:
        print('!! 没拿到读回结果')
        return 4
    got = {d['tp']: d['v'] for d in final}
    expected = {}
    for k, w in want.items():
        if k in add_types:
            # 刚过零点时，App 往往只建出了今天的热量/距离行，还没有步数(40002)行。
            # “没有旧值”就等于 0，不能把它当成读取失败；否则次日第一跑永不落库。
            if k not in initial:
                print('[daystat] 累加模式当日缺键 type=%s，按 0 起算 initial=%s' % (k, initial))
            expected[k] = int(round(float(initial.get(k, 0) or 0))) + int(w)
        elif add or add_types:
            expected[k] = max(int(round(float(initial.get(k, 0)))), int(w))
        else:
            expected[k] = int(w)
    print('[daystat] initial=%s expected=%s readback=%s'
          % ({str(k): initial.get(k) for k in want}, {str(k): expected[k] for k in want},
             {str(k): got.get(k) for k in want}), flush=True)
    # 判定：最终读回必须达到本次目标（ADD 时是「起始值 + 本次贡献」）。
    # 不能只拿本次增量去比旧日总量：那样任何 skip 都会假通过、新步数根本没上传。
    bad = []
    for k, v in expected.items():
        g = got.get(k)
        if g is None or int(round(float(g))) < v:
            bad.append(k)
    if not bad:
        print('[daystat] OK')
        return 0
    print('!! 未达标类型: %s' % bad)
    return 3


def main():
    a = sys.argv[1:]
    if not a:
        print(__doc__)
        return 2
    if '--read' in a:
        got = read_today()
        print(json.dumps(got, ensure_ascii=False))
        return 0
    steps, dist_m, kcal, dur_s = (float(x) for x in a[:4])
    add = '--add' in a
    add_steps_only = '--add-steps-only' in a
    if add and add_steps_only:
        print('!! --add 与 --add-steps-only 不能同时使用')
        return 2
    add_types = [40002] if add_steps_only else None
    return write_today(steps, dist_m, kcal, dur_s, add=add, add_types=add_types)


if __name__ == '__main__':
    sys.exit(main())
