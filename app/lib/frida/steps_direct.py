# -*- coding: utf-8 -*-
"""steps_direct.py — 不 hook 任何 Java 方法，只用 choose 拿实例 + 直接写字段值。

为什么不用 hook：
  * hook MotionPathSimplify 的 request*/save* → 被 jpx$d.run 定时线程调用
    → artQuickGenericJniTrampoline 崩（实测 tombstone ×4）
  * hook Bundle 落点（jsx.e/jtd.e/SL.e）→ 命中不稳定，JIT 内联后静默

做法：
  每 1.5s 用 F.choose 扫活着的 MotionPathSimplify 实例（ClassLoader 2/3 各扫一遍），
  每 60ms 直接写字段 totalSteps / mRealTimeSteps / avgStepRate / bestStepRate / mStartSteps。
  字段写走 field .value（JNI SetIntField），不碰 ArtMethod，不触发 trampoline 崩溃。

参数: <pid> <target_steps> <cadence> [--rate]

  默认（定值模式）：直接把 totalSteps 写成 target_steps。
  并发跑时主机 CPU 被抢，App 的真实运动时间会比预定长 10~30%，
  定值模式会让「平均步频 = 步数/时长」被拖低（实测 165、150，正常人 170~185）。
  --rate 模式改为按目标步频随真实时间累加：
      steps = cad/60 * 已跑秒数（有 ±2% 抖动 + 每 2~4 分钟一次 8~15 秒整理呼吸的小停顿）
  这样步频恒定、步数自然匹配真实时长，步幅 = 距离/步数 也回到 0.95~1.05 的合理区间。
"""
import sys, json, time, os, threading
import frida

# 多开：每实例的 frida-server 经 adb forward 映射到本机不同端口
#   vm0 -> 127.0.0.1:27042, vm1 -> 127.0.0.1:27043 ...
DEV = os.environ.get('FRIDA_DEV') or '127.0.0.1:27042'
PID = int(sys.argv[1])
STEPS = int(sys.argv[2]) if len(sys.argv) > 2 else 400
CAD = int(sys.argv[3]) if len(sys.argv) > 3 else 167
RATE = False
STRIDE = 1.02
AMP = 0.0          # >0 时在同一会话里一起写海拔（TrackAltitudeMgr.a）
AFTER = 0          # startTime 下界（毫秒）。只认这个时间之后创建的 MotionPathSimplify。
for i, x in enumerate(sys.argv):
    if x == '--rate':
        RATE = True
    if x == '--stride':
        STRIDE = float(sys.argv[i + 1])
    if x == '--amp':
        AMP = float(sys.argv[i + 1])
    if x == '--after':
        AFTER = int(float(sys.argv[i + 1]))
if '--no-alt' in sys.argv:
    AMP = 0.0

JS = r'''
var STEPS = __STEPS__;
var CAD   = __CAD__;
var RATE  = __RATE__;
var AMP   = __AMP__;
var AFTER = __AFTER__;
var STRIDE = __STRIDE__;
var CLS = 'com.huawei.hwfoundationmodel.trackmodel.MotionPathSimplify';
var insts = [];
var sent = 0, statNote = 0, altNote = 0;
function note(o) {
  var k = (o && o.k) ? o.k : '';
  if (k === 'stat'    && (statNote++ % 5) !== 0) return;   // 3s x5 = 15s 一条
  if (k === 'altStat' && (altNote++  % 5) !== 0) return;   // 6s x5 = 30s 一条
  if (sent < 20000) { sent++; send(o); }
}

// 定值模式写死；--rate 模式按真实时间累积，步频恒定、步数匹配实际时长。
var t0 = Date.now();
var acc = 0, armed = false;
// 结束前由主控通过 script.post 灌入最终值：跑完后才知道真实时长与真实 App 距离，
// 那时才能把「步数 / 步频」写到自洽（步幅 = App距离 / 步数）。
var FINAL = -1, FINAL_CAD = 0;
recv('set', function(m){
  if (!m) return;
  if (m.steps) { FINAL = m.steps; FINAL_CAD = m.cad || 0; note({k:'final', s:FINAL, c:FINAL_CAD}); }
});
function liveCad(t){
  if (t < 5) return Math.round(CAD);
  return Math.round(acc / (t / 60.0));
}
function liveSteps(o){
  if (!RATE) return STEPS;
  // 用记录对象自己的 totalTime（App 的本次运动计时）现算，而不是靠 JS 定时器逐拍累加。
  // 实测 Frida 的 200ms 定时器在 App 收尾/主线程繁忙时会停摆：计时器最后一次停在 36.6s，
  // 实际记录已 74s，导致 110m 只写 84 步且步频/步幅自相矛盾。totalTime 在 Java 对象里，
  // 每次 setter/getter/序列化出口现读，定时器停摆也不丢时间。
  var secs = 0;
  try { if (o && o.totalTime) secs = o.totalTime.value / 1000.0; } catch(e){}
  if (secs > 0) {
    if (secs > 6 * 3600) secs = 6 * 3600;
    acc = CAD / 60.0 * secs;
  }
  return Math.round(acc);
}

var factories = [];
Java.enumerateClassLoadersSync().forEach(function(loader, li){
  var seen = false;
  try { loader.loadClass(CLS); seen = true; } catch(e){}
  if (!seen) return;
  var F = null;
  try { F = Java.ClassFactory.get(loader); F.use(CLS); } catch(e){ note({k:'fcErr', li:li, e:''+e}); return; }
  factories.push({F:F, li:li});
  note({k:'factory', li:li});
});

if (!factories.length) note({k:'noFactory'});

// ============ 序列化出口盖章（决定性修复） ============
// 探针 probe_ser.py 实测：App 每隔 ~1.5 秒落一次盘，每次 writeObject 传的对象
// hashCode 都不一样（98835994 / 77984386 / 161574366 …），dist 却在稳定增长。
// 也就是说 App 每次都 new 一个 MotionPathSimplify 拷贝出来再序列化，
// 而我们 Java.choose 到的实例跟这个拷贝根本不是同一个对象 ——
// 无论 writeAll 多勤快地往 choose 到的实例上写，都进不了磁盘（simplemotion_back.txt 里
// totalSteps 恒 0、mStartSteps 恒 -1 的哨兵值就是这么来的）。
// 所以改成在序列化出口直接盖章：命中 MotionPathSimplify 就先把步数字段写死再放行。
var serHits = 0, serWrites = 0;

function stampSteps(o, MP){
  try {
    var s = (FINAL >= 0) ? FINAL : liveSteps(o);
    var c = (FINAL >= 0 && FINAL_CAD) ? FINAL_CAD : Math.round(CAD);
    if (!(s > 0)) return;
    // 步频必须和「步数 / 本对象自己的时长」一致。
    // 否则 setter 那边算出的自洽值会被这里又覆盖成固定档，App 判定数据不自洽，
    // 详情页就把「平均步频」整行隐藏（实测：步数 953 / 340s 却写 178 → 只剩步幅和步数）。
    try {
      var t = o.totalTime.value;
      if (t > 60000) {
        var cc = Math.round(s / (t / 60000.0));
        if (cc > 120 && cc < 240) c = cc;
      }
    } catch(e){}
    try { o.totalSteps.value = s; } catch(e){}
    try { o.mRealTimeSteps.value = s; } catch(e){}
    try { o.mStartSteps.value = 0; } catch(e){}
    try { o.avgStepRate.value = c; } catch(e){}
    try { o.bestStepRate.value = c + 8; } catch(e){}
    serWrites++;
  } catch(e){}
}

if (factories.length) {
  // 对每个 classloader 各取一份 use()，写字段时用「属于它的那一个」wrapper。
  // 原来只看 factories[0]：实例属于另一个 loader 时 isInstance 为 false、直接跳过，
  // 于是 totalSteps 一直是 0（实测 12/4 22:04 那条：mRealTimeSteps=1795，totalSteps=0）。
  // RATE 模式的步数随真实经过时间累积；所有盖章出口、setter 兜底必须读同一个动态值，
  // 否则定值 STEPS（计划全量）会把短跑/提前中止的真实步数覆盖成比如 6000。
  function stepTarget(o){ return (FINAL >= 0) ? FINAL : liveSteps(o); }
  function cadTarget(){
    if (FINAL >= 0 && FINAL_CAD) return FINAL_CAD;
    return Math.round(CAD);
  }
  var MPall = [];
  factories.forEach(function(f){
    try { MPall.push(f.F.use(CLS)); } catch(e){}
  });
  var castErr = 0;
  // wrapper 必须来自对象自己的 classLoader：
  // 用别的 loader 的 wrapper 去 cast，setter 静默失败、字段兜底 SetIntField 会写坏堆
  //（v5/v6 实测 art::gc::Verification::LogHeapCorruption → abort）。
  var facCache = {};
  function wrapperFor(o){
    var cl = null, key = 'boot';
    try { cl = o.getClass().getClassLoader(); } catch(e){ return null; }
    if (cl !== null) { try { key = '' + cl.hashCode(); } catch(e){ key = 'anon'; } }
    if (Object.prototype.hasOwnProperty.call(facCache, key)) return facCache[key];
    var w = null;
    try { w = Java.ClassFactory.get(cl).use(CLS); } catch(e){ w = null; }
    facCache[key] = w;
    return w;
  }
  function stampAny(o){
    var name = '';
    try { name = o.getClass().getName(); } catch(e){ return false; }
    if (name !== CLS) return false;
    var w = wrapperFor(o);
    if (w === null) return false;
    var x = null;
    try { x = Java.cast(o, w); } catch(e){ castErr++; return false; }
    // 只调 save* 方法。任何 .value 直写都可能跨 loader 用错 fieldID 而写坏堆。
    try { x.saveTotalSteps(stepTarget(o)); } catch(e){}
    try { x.saveRealTimeSteps(stepTarget(o)); } catch(e){}
    try { x.saveStartSteps(0); } catch(e){}
    try { x.saveAvgStepRate(cadTarget()); } catch(e){}
    try { x.saveBestStepRate(cadTarget() + 8); } catch(e){}
    serWrites++;
    return true;
  }
  var OOS = Java.use('java.io.ObjectOutputStream');
  // writeUnshared 是单独的重载：App 收尾落 simplemotion_back.txt 走的就是它，
  // 只挂 writeObject 时那条最终写入根本不经过我们的钩子（实测 serHit 有数但落盘 totalSteps=0）。
  var seenCls = {};
  ['writeObject', 'writeUnshared'].forEach(function(mn){
    try {
      var origW = OOS[mn].overload('java.lang.Object');
      origW.implementation = function(o){
        try {
          if (o !== null) {
            var cn = '?';
            try { cn = '' + o.getClass().getName(); } catch(e){}
            var hit = stampAny(o);
            if (hit) {
              serHits++;
              if (serHits <= 40 || serHits % 50 === 0) note({k:'serHit', n:serHits, m:mn, cn:cn});
            } else if (!seenCls[cn]) {
              seenCls[cn] = 1;
              note({k:'serSee', m:mn, cn:cn});
            }
          }
        } catch(e){}
        return origW.call(this, o);
      };
      note({k:'serHook', ok:true, m:mn});
    } catch(e){ note({k:'serHookErr', m:mn, e:''+e}); }
  });

  // 递归出口：嵌套对象只走私有 writeObject0(Object, boolean)，公开方法里看不到。
  var serNest = 0, nestHook = 0;
  try {
    var zovs = OOS.writeObject0.overloads || [];
    for (var zi = 0; zi < zovs.length; zi++) {
      (function(ov){
        try {
          var at = ov.argumentTypes || [];
          if (at.length !== 2) return;
          var origZ = ov.implementation;
          // frida 对 private native 重载有时取不到原实现（返回 null），
          // 硬挂会每次调用都抛 TypeError 把序列化打断 —— 宁可跳过。
          if (origZ === null) { note({k:'nestSkip', i:zi}); return; }
          ov.implementation = function(){
            var a0 = arguments.length ? arguments[0] : null;
            try {
              if (a0 !== null && stampAny(a0)) {
                serNest++;
                if (serNest <= 100 || serNest % 50 === 0) note({k:'serNest', n:serNest});
              }
            } catch(e){}
            return origZ.apply(this, arguments);
          };
          nestHook++;
        } catch(e){ note({k:'nestHookErr', e:''+e}); }
      })(zovs[zi]);
    }
  } catch(e){ note({k:'nestHookErr', e:''+e}); }
  note({k:'nestHook', n:nestHook});

  // 收官哨兵：App 打印汇总日志走的是 MotionPathSimplify.printReleaseSimplifyLog()，
  // 那一刻 this 就是要落库的最终汇总对象。10km 那轮 App 从未调用 saveTotalSteps /
  // saveAvgStepRate（setter 全没触发），setter 兜底因此失效；这里直接对 this 盖章。
  var prLog = 0;
  factories.forEach(function(f){
    try {
      var MPx = f.F.use(CLS);
      MPx.printReleaseSimplifyLog.implementation = function(){
        try {
          var ts = -1, rt = -1, st = -1, av = -1;
          try { ts = this.requestTotalSteps(); } catch(e){}
          try { rt = this.requestRealTimeSteps(); } catch(e){}
          try { st = this.requireStartSteps(); } catch(e){}
          try { av = this.requestAvgStepRate(); } catch(e){}
          prLog++;
          if (prLog <= 40 || prLog % 20 === 0) note({k:'prLog', n:prLog, ts:ts, rt:rt, st:st, av:av});
          stampAny(this);
        } catch(e){ note({k:'prLogErr', e:''+e}); }
        return this.printReleaseSimplifyLog();
      };
    } catch(e){ note({k:'prHookErr', li:f.li, e:''+e}); }
  });
  note({k:'prHook', n:prLog});

  // ============ 拦住 save* setter（真正的决定性修复） ============
  // 探针 probe_step.py 实测：App 收尾时自己反复调用
  //   saveTotalSteps(0) / saveAvgStepRate(0) / saveBestStepRate(0)
  // 把我们在字段里写的值全部覆盖成 0（MuMu 没有 step_counter 传感器，
  // App 拿不到硬件计步，跑完就把这三项归零）。所以光写字段、光在序列化出口
  // 盖章都不够 —— 必须拦住 setter，把它的入参换掉。
  var setterHits = 0;
  var getterHits = 0;
  function forceSteps(o){ return (FINAL >= 0) ? FINAL : liveSteps(o); }
  function forceCad(){ return (FINAL >= 0 && FINAL_CAD) ? FINAL_CAD : Math.round(CAD); }

  // 关键：MotionPathSimplify 被多个 classloader 各加载了一份（日志里的 factory li:2 / li:3）。
  // 只在 factories[0] 上 hook setter，另一个 classloader 的对象照样被 App 自己清零 ——
  // 这就是 totalSteps 能落库（走全局的 writeObject 出口盖章）而 avgStepRate 落不进去的原因。
  // 所以对所有 classloader 都挂一遍。
  function hookSetterOn(MPx, mn, pick){
    try {
      var om = MPx[mn].overload('int');
      om.implementation = function(v){
        var nv = pick.call(this, v);
        if (nv !== v) {
          setterHits++;
          if (setterHits <= 6 || setterHits % 100 === 0) note({k:'setFix', m:mn, from:v, to:nv});
        }
        return om.call(this, nv);
      };
    } catch(e){ note({k:'setHookErr', m:mn, e:''+e}); }
  }

  function hookAllSetters(MPx, tag){
    var fs = [['saveTotalSteps', function(v){ var s = forceSteps(this); return (s > 0) ? s : v; }],
              ['saveRealTimeSteps', function(v){ var s = forceSteps(this); return (s > 0) ? s : v; }],
              // 步频必须和「步数 / 实际时长」自洽，否则 App 会认为数据异常、整行隐藏。
              ['saveAvgStepRate', function(v){
                 var s = forceSteps(this);
                 var t = 0;
                 try { t = this.totalTime.value; } catch(e){}
                 if (s > 0 && t > 60000) {
                   var c = Math.round(s / (t / 60000.0));
                   if (c > 120 && c < 240) return c;
                 }
                 var d = forceCad();
                 return (d > 0) ? d : v;
               }],
              ['saveBestStepRate', function(v){
                 var s = forceSteps(this);
                 var t = 0;
                 try { t = this.totalTime.value; } catch(e){}
                 if (s > 0 && t > 60000) {
                   var c2 = Math.round(s / (t / 60000.0)) + 8;
                   if (c2 > 128 && c2 < 250) return c2;
                 }
                 var d2 = forceCad() + 8;
                 return (d2 > 0) ? d2 : v;
               }],
              ['saveStartSteps', function(v){ return 0; }]];
    fs.forEach(function(p){ hookSetterOn(MPx, p[0], p[1]); });
    note({k:'setHook', ok:true, li:tag, steps:forceSteps(), cad:forceCad()});
  }

  factories.forEach(function(f, i){
    try { hookAllSetters(f.F.use(CLS), f.li); } catch(e){ note({k:'setHookErr', li:f.li, e:''+e}); }
  });

  // ============ 兜底：直接拦 getter ============
  // 实测（F1~F4）：setter 拦住了、simplemotion.txt 里 avgStepRate=178，
  // 但详情页仍不显示「平均步频」；probe_rate 读出 rate=0 而 steps=953 ——
  // 说明详情页读的是另一份对象，setter 没经过它。
  // 所以再挂 requestAvgStepRate/requestBestStepRate：值为 0 时按
  // steps/(totalTime/60000) 现算返回，不依赖任何写入时机。
  function hookGetter(MPx, mn, plus){
    try {
      var om = MPx[mn].overload();
      om.implementation = function(){
        var v = om.call(this);
        if (v > 0) return v;
        var s = 0, t = 0;
        try { s = this.totalSteps.value; } catch(e){}
        if (!(s > 0)) { try { s = this.mRealTimeSteps.value; } catch(e){} }
        try { t = this.totalTime.value; } catch(e){}
        if (s > 0 && t > 60000) {
          var c = Math.round(s / (t / 60000.0)) + (plus || 0);
          if (c > 120 && c < 250) { getterHits++; return c; }
        }
        return v;
      };
    } catch(e){ note({k:'getHookErr', m:mn, e:''+e}); }
  }
  factories.forEach(function(f){
    try {
      var MPx = f.F.use(CLS);
      hookGetter(MPx, 'requestAvgStepRate', 0);
      hookGetter(MPx, 'requestBestStepRate', 8);
      // 步数那行也是同一个问题：真机上 totalSteps 可能被 App 归零，
      // 而 mRealTimeSteps 里还留着真实值（实测 1310 米那条：totalSteps=0 / mRealTimeSteps=1795）。
      try {
        var ot = MPx['requestTotalSteps'].overload();
        ot.implementation = function(){
          var v = ot.call(this);
          if (v > 0) return v;
          var r = 0;
          try { r = this.mRealTimeSteps.value; } catch(e){}
          if (r > 0) { getterHits++; return r; }
          return v;
        };
      } catch(e){ note({k:'getHookErr', m:'requestTotalSteps', e:''+e}); }
      try {
        var orr = MPx['requestRealTimeSteps'].overload();
        orr.implementation = function(){
          var v = orr.call(this);
          if (v > 0) return v;
          var t = 0;
          try { t = this.totalSteps.value; } catch(e){}
          if (t > 0) { getterHits++; return t; }
          return v;
        };
      } catch(e){ note({k:'getHookErr', m:'requestRealTimeSteps', e:''+e}); }
    } catch(e){ note({k:'getHookErr', li:f.li, e:''+e}); }
  });
  note({k:'getHook', ok:true});
}

// 本次跑步的 startTime（毫秒）。App 内存里躺着一堆历史记录的 MotionPathSimplify，
// 只有 startTime 最新的那个才是本次会话、才会被落库。
// 马拉松那次就是栽在这：实例涨到 9~10 个，splice 按"最新 8 个"丢掉最老的，
// 而最老的那个恰恰是本次会话的原件 → 它保持 totalSteps=0 被写进 simplemotion_back.txt
// （实测 totalSteps=0 / mRealTimeSteps=0 / avgStepRate=0 / mStartSteps=-1，其它字段全对）。
// 判据取「最大 startTime」而不是「第一个见到的」：attach 时内存里只有历史记录，
// 第一个见到的一定是旧的，按第一个定目标等于把真正要跑的那个排除掉。
var targetStart = -1;
var dropped = 0;

function startOf(o){
  try { var v = o.startTime.value; return (v && v > 1e12) ? v : 0; } catch(e){ return 0; }
}

function scan(){
  var cand = [];
  factories.forEach(function(f){
    try {
      f.F.choose(CLS, {
        onMatch: function(o){ cand.push({o:o, li:f.li, st:startOf(o)}); },
        onComplete: function(){}
      });
    } catch(e){ note({k:'chooseErr', li:f.li, e:''+e}); }
  });
  if (!cand.length) return;
  // 先按 --after 切一刀：attach 时内存里全是历史记录（K1 那次拿到的是昨天 22:40 的对象，
  // 写进去的步数落到了历史记录上，本次记录 totalSteps 仍是 0）。
  // AFTER 由主控传「挂载时刻的主机毫秒」，本次会话的 startTime 一定 >= 它。
  var pool = cand;
  if (AFTER > 0) {
    pool = [];
    for (var i=0;i<cand.length;i++){
      if (cand[i].st >= AFTER - 5000) pool.push(cand[i]);
      else dropped++;
    }
    if (!pool.length) { insts = []; return; }   // 本次记录还没建出来，别拿历史的凑数
  }
  var maxSt = 0;
  for (var i=0;i<pool.length;i++) if (pool[i].st > maxSt) maxSt = pool[i].st;
  if (maxSt > 0 && maxSt !== targetStart) {
    targetStart = maxSt;
    note({k:'tgt', st:maxSt, all:pool.length, raw:cand.length, after:AFTER});
  }
  var keep = [], seen = [];
  for (var i=0;i<pool.length;i++){
    var c = pool[i];
    if (targetStart > 0 && c.st > 0 && Math.abs(c.st - targetStart) > 3000) { dropped++; continue; }
    var dup = false;
    for (var j=0;j<keep.length;j++){ try { if (keep[j].o.equals(c.o)) { dup = true; break; } }catch(e){} }
    if (!dup) keep.push(c);
  }
  if (keep.length && keep.length !== insts.length) note({k:'found', n:keep.length});
  insts = keep;
  // 兜底上限：只写本次会话的实例，正常是 1~3 个；极端情况下也别让 writeAll 把 JS 线程压满
  if (insts.length > 12) insts.splice(0, insts.length - 12);
}

function writeAll(){
  // 关键：frida 是在 App 还没开跑时就挂上的（要抢在进跑步页之前）。
  // 若从 attach 就开始累积，前面进页/点开始那 20~40 秒会白算几十步。
  // 所以真正拿到运动实例（MotionPathSimplify 出现 = 记录已开始）才把计时清零。
  if (!armed) {
    if (!insts.length) return;
    armed = true; t0 = Date.now(); acc = 0;
    note({k:'armed', st:targetStart});
    // 已拿到实例 → 扫描大幅降频到 30 秒。
    //
    // 这里是 R5K（5km）那条只记到 2.60 公里的真凶：
    //   F.choose() 是同步全堆遍历，执行期间整个 App 进程 STW（所有 Java 线程被挂起）。
    //   R5K 跑了 27:27，日志里 stat 只有 192 条（3 秒一次应该有 540 条）→ JS 线程被
    //   choose 挤掉了 65% 的时间，等价于 App 每 8 秒里有 5 秒是冻结的。
    //   结果：App 的 location 回调线程拿不到 CPU，Android 的 LocationProviderManager
    //   投递队列溢出后直接丢弃 —— dumpsys 里 10051/com.huawei.health 总共只收到
    //   locations=420（27:27 按 2s 间隔应该有 800+），logcat 里
    //   "gps provider delivered location[1] to 10051/com.huawei.health" 在
    //   01:11:55 彻底断掉，而 provider 的 ProviderRequest 一直注册着没退。
    //   于是 App 计时器照跑（notification 每秒刷新），距离却停在 2.94km 不再增长。
    //
    // 所以 armed 之后彻底停掉 scan —— 一次 choose 都不再调。
    // 真正落盘靠的是 writeObject/writeUnshared 出口盖章 + save* setter 拦截，
    // 那两条路径都不需要 choose；scan 的唯一职责是「初次认出本次会话的实例」，
    // 认出之后继续扫只会白白冻住 App。
    try { clearInterval(scanTimer); scanTimer = null; } catch(e){}
    note({k:'scanOff'});
  }
  var t = (Date.now() - t0) / 1000.0;
  var c0 = (FINAL >= 0 && FINAL_CAD) ? FINAL_CAD : Math.round(CAD);
  for (var i=0;i<insts.length;i++){
    var o = insts[i].o;
    var s = (FINAL >= 0) ? FINAL : liveSteps(o);
    var c = c0;
    // 步频必须与该对象自己的时长自洽；短跑 (<60s) 沿用目标步频。
    if (FINAL >= 0 || RATE) {
      try {
        var tt = o.totalTime.value;
        if (tt > 60000) {
          var cc = Math.round(s / (tt / 60000.0));
          if (cc > 120 && cc < 240) c = cc;
        }
      } catch(e){}
    }
    try { o.mRealTimeSteps.value = s; } catch(e){}
    try { o.totalSteps.value = s; } catch(e){}
    try { o.mStartSteps.value = 0; } catch(e){}
    try { o.avgStepRate.value = c; } catch(e){}
    try { o.bestStepRate.value = c + 8; } catch(e){}
  }
}

setTimeout(scan, 200);
// 注意：原来这里还有一个独立的 setInterval(scan, 1500)，和下面的 scanTimer 是两个定时器，
// 等于 3 秒内扫两次，而且 clearInterval(scanTimer) 只能清掉其中一个 → 降频从来没真正生效过。
// 现在只留一个由 scanTimer 管理的定时器（先声明再启动，否则 clearInterval 拿到 undefined）。
var scanTimer = null;
var scanCount = 0;
function kickScan(){
  setTimeout(scan, 200);
  // 2 秒一次（原来 1.5 秒）。choose 是同步全堆遍历 + STW，光挂载到起跑这 30 秒
  // 里扫 20 次就够把 App 冻住几次；再密只会让 App 的 location 回调更容易被丢。
  scanTimer = setInterval(function(){
    scanCount++;
    // 兜底：5 分钟还没认出实例，说明这条根本没建记录对象，继续扫只会白冻 App。
    if (!armed && scanCount > 150) {
      try { clearInterval(scanTimer); } catch(e){}
      scanTimer = null;
      note({k:'scanGiveUp', n:scanCount});
      return;
    }
    scan();
  }, 2000);
}
kickScan();
setInterval(function(){
  writeAll();
  var snap = [];
  for (var i=0;i<insts.length && i<3;i++){
    var o = insts[i].o;
    try { snap.push([o.totalSteps.value, o.mRealTimeSteps.value, o.avgStepRate.value]); } catch(e){ snap.push('?'); }
  }
  note({k:'stat', n:insts.length, sn:serNest, ce:castErr, v:snap, a:altArr.length, tgt:targetStart, dr:dropped});
}, 3000);
setInterval(writeAll, 200);

// ============ 海拔（TrackAltitudeMgr.a = P_ref） ============
// 海拔公式：alt = 44330 * (1 - (P_cur/P_ref)^0.1903)
// P_cur（气压传感器）恒 1013.25，P_ref 就是 TrackAltitudeMgr.a，1 hPa ≈ 8.2 m。
// 坑1：该类同时有字段 a..o 与同名方法 a()..n()，o.a.value 会解析成方法返回 undefined，
//      必须 getDeclaredField('a').setDouble(instance, v)。
// 坑2：TrackAltitudeMgr 存在多个实例，未初始化的那些读出来是 -1 哨兵值；
//      按"第一个读到的值"定基线会让海拔恒定、爬升落成 0.0 米。只接受 (100,1100) 且贴身跟踪。
// 坑3：F.choose 是同步堆遍历，反复调用会把 frida JS 线程永久堵死（实测撑到 90~230s 就废），
//      所以只在前 90 秒扫 6 次，之后纯写。
var altArr = [], altBase = null, altN = 0, altSet = 0, altRound = 0, altT0 = Date.now(), altShown = 0;
var altFld = null, altF = null;

function altWave(){
  var t = (Date.now() - altT0) / 1000.0;
  // 慢周期为主：操场海拔起伏来自跑道高差而非气压抖动。
  // 周期越短振幅越大，App 侧"累计爬升"会累加成几十米（曾出过 69.7m）。
  return AMP * Math.sin(2 * Math.PI * t / 600.0)
       + AMP * 0.25 * Math.sin(2 * Math.PI * t / 280.0 + 1.3)
       + AMP * 0.07 * Math.sin(2 * Math.PI * t / 140.0 + 0.6);
}
function altOK(v){ return v !== null && v !== undefined && v > 100 && v < 1100; }

if (AMP > 0) {
  Java.enumerateClassLoadersSync().forEach(function(ld, i){
    if (altF) return;
    try {
      ld.loadClass('com.huawei.healthcloud.plugintrack.manager.TrackAltitudeMgr');
      var f = Java.ClassFactory.get(ld);
      f.use('com.huawei.healthcloud.plugintrack.manager.TrackAltitudeMgr');
      altF = f; note({k:'altLd', li:i});
    } catch(e){}
  });
}
if (AMP > 0 && altF) {
  try {
    var U = altF.use('com.huawei.healthcloud.plugintrack.manager.TrackAltitudeMgr');
    altFld = U.class.getDeclaredField('a');
    altFld.setAccessible(true);
    note({k:'altFld', ok:true, t:'' + altFld.getType()});
  } catch(e){ note({k:'altFldErr', e:'' + e}); altFld = null; }
}

function altWork(){
  if (!altFld) return;
  altRound++;
  var w = altWave(), alive = 0;
  for (var i = altArr.length - 1; i >= 0; i--) {
    var o = altArr[i], cur = null;
    try { cur = altFld.getDouble(o); } catch(e){ altArr.splice(i,1); continue; }
    if (cur === null || cur === undefined) { altArr.splice(i,1); continue; }
    if (!altOK(cur) && altBase === null) { altArr.splice(i,1); continue; }
    if (altBase !== null && (cur < altBase - 60 || cur > altBase + 60)) { altArr.splice(i,1); continue; }
    alive++;
    if (altBase === null) { altBase = cur; note({k:'altBase', v:cur}); }
    try { altFld.setDouble(o, altBase + w); altSet++; }
    catch(e){ if (altShown++ < 5) note({k:'altSErr', e:'' + e}); }
  }
  if (alive !== altN) { altN = alive; note({k:'altInst', n:alive}); }
}

function altSweep(){
  if (!altFld || !altF) return;
  try {
    var tmp = [];
    altF.choose('com.huawei.healthcloud.plugintrack.manager.TrackAltitudeMgr', {
      onMatch: function(o){ if (tmp.length < 8) tmp.push(o); },
      onComplete: function(){
        if (tmp.length) { altArr = tmp; altN = tmp.length; note({k:'altSweep', n:tmp.length}); }
      }
    });
  } catch(e){ if (altShown++ < 2) note({k:'altChooseErr', e:'' + e}); }
}

if (altFld) {
  setInterval(altWork, 100);
  [2000, 6000, 12000, 25000, 50000, 90000].forEach(function(ms){ setTimeout(altSweep, ms); });
  setInterval(function(){
    note({k:'altStat', r:altRound, inst:altN, w:altSet});
  }, 6000);
}

note({k:'ready'});
'''


def on_message(m, d):
    if m.get('type') == 'send':
        p = m.get('payload') or {}
        if p.get('k') == 'stat' and p.get('n') == 0:
            return
        print(json.dumps(p, ensure_ascii=False)[:400], flush=True)
    else:
        print('[ERR]', json.dumps(m, ensure_ascii=False)[:400], flush=True)


dev = frida.get_device_manager().add_remote_device(DEV)
sc = dev.attach(PID).create_script(
    JS.replace('__STEPS__', str(STEPS))
      .replace('__CAD__', str(CAD))
      .replace('__RATE__', 'true' if RATE else 'false')
      .replace('__AMP__', repr(float(AMP)))
      .replace('__AFTER__', str(int(AFTER)))
      .replace('__STRIDE__', repr(STRIDE)))
sc.on('message', on_message)
sc.load()
print('[+] attached pid %d target_steps=%d cad=%d rate=%s' % (PID, STEPS, CAD, RATE), flush=True)


def stdin_loop():
    """跑完时主控往 stdin 写一行 JSON：{"steps":651,"cad":172}，
    脚本把它 post 给 JS，JS 用最终值覆盖所有实例的步数/步频字段。
    这样「步数 = App 侧距离 / 步幅」「步频 = 步数 / App 侧时长」才自洽。"""
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            d = json.loads(line)
        except Exception:
            continue
        try:
            sc.post(d)
            print('[<] post %s' % json.dumps(d, ensure_ascii=False), flush=True)
        except Exception as e:
            print('[!] post failed %s' % e, flush=True)


threading.Thread(target=stdin_loop, daemon=True).start()
while True:
    time.sleep(20)
    print('[.] alive', flush=True)
