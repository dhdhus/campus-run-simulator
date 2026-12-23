# -*- coding: utf-8 -*-
"""清掉「设备步数增量」缓存与当日统计，让群组三项只反映本轮跑步。
来源（已定位）：shared_prefs/daemonService_perference_newFile.xml 的
device_diff_steps/todaySensorSteps、shared_prefs/huawei_hihealth.xml 的
...step_sum_diff_value_acc、files/mmkv/xiaomi_step、files/mmkv/10000 的
three_circle_data_version_2 / first_day_run_record、keyvaldb_unencrypt 的 ...step_sum_dvalue、
以及 hihealth_stat_day 当日 40002/40003/40004/47101 与派生行、sample_point_health 源行。
用法: python reset_daycache.py [--keep-run]   退出码 0=已清并重启
"""
import sys, subprocess, time, re, os, json, tempfile
sys.stdout.reconfigure(encoding='utf-8')
APP_DIR = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'app'))
ADB = os.environ.get('CAMPUS_ADB') or os.path.join(APP_DIR, 'runtime', 'adb.exe')
SER = os.environ.get('ADB_SERIAL') or '127.0.0.1:16384'
PKG = 'com.huawei.health'

def sh(c, t=60):
    p = subprocess.run([ADB, '-s', SER, 'shell', c], capture_output=True, timeout=t)
    return (p.stdout + p.stderr).decode('utf-8', 'ignore')

PREFS_DAEMON = '/data/data/com.huawei.health/shared_prefs/daemonService_perference_newFile.xml'
PREFS_HH = '/data/data/com.huawei.health/shared_prefs/huawei_hihealth.xml'

def read_dev(path):
    p = subprocess.run([ADB, '-s', SER, 'exec-out', 'cat', path], capture_output=True, timeout=60)
    return p.stdout.decode('utf-8', 'replace')

def write_dev(path, text):
    tmp = '/data/local/tmp/_pref_new.xml'
    local = os.path.join(tempfile.gettempdir(), '_campusrun_pref_new.xml')
    with open(local, 'w', encoding='utf-8', newline='\n') as f:
        f.write(text)
    subprocess.run([ADB, '-s', SER, 'push', local, tmp], capture_output=True, timeout=60)
    sh('cp %s %s && chown system:system %s && chmod 660 %s && restorecon %s' % (tmp, path, path, path, path))

def patch_prefs():
    # 1) daemon prefs: device_diff_steps=0, todaySensorSteps=0
    t = read_dev(PREFS_DAEMON)
    if t:
        n0 = t
        t = re.sub(r'(device_diff_steps">[0-9]+##)\s*[0-9]+', r'\g<1>0', t)
        t = re.sub(r'(&quot;todaySensorSteps&quot;:)\s*[0-9]+', r'\g<1>0', t)
        t = re.sub(r'("todaySensorSteps":)\s*[0-9]+', r'\g<1>0', t)
        if t != n0:
            write_dev(PREFS_DAEMON, t)
            print('[pref] daemon patched')
    # 2) huawei_hihealth prefs: <int name="<uid>step_sum_diff_value_acc" value="7500" /> -> 0
    t = read_dev(PREFS_HH)
    if t:
        n0 = t
        t = re.sub(r'(name="[0-9]*step_sum_diff_value_acc"\s+value=")[0-9]+', r'\g<1>0', t)
        if t != n0:
            write_dev(PREFS_HH, t)
            print('[pref] huawei_hihealth patched')
    out = sh('grep -o -E "device_diff_steps[^<]*|todaySensorSteps&quot;:[0-9]+|step_sum_diff_value_acc. value=.[0-9]+" %s %s' % (PREFS_DAEMON, PREFS_HH))
    print('[pref] now:', out.strip()[:400])

def clean_mmkv():
    import frida
    pid = 0
    for _ in range(20):
        out = sh('pidof %s' % PKG).split()
        if out:
            pid = int(out[0]); break
        time.sleep(1)
    if not pid:
        print('[mmkv] app not running'); return
    raw = os.environ.get('FRIDA_DEV', '27042').strip()
    endpoint = raw if ':' in raw else ('127.0.0.1:%s' % raw)
    dev = frida.get_device_manager().add_remote_device(endpoint)
    sess = dev.attach(pid)
    js = sess.create_script(r'''
Java.perform(function(){
  try{
    var MMKV=Java.use('com.tencent.mmkv.MMKV');
    var m1=MMKV.mmkvWithID('xiaomi_step'); m1.clear(); m1.sync();
    var m2=MMKV.mmkvWithID('10000');
    ['three_circle_data_version_2','first_day_run_record','today_sensor_steps','last_step'].forEach(function(k){
      try{ if(m2.containsKey(k)){ m2.remove(k); } }catch(e){}
    });
    m2.sync();
    send('mmkv cleared; xiaomi_step keys='+m1.allKeys().length+' 10000 keys='+m2.allKeys().length);
  }catch(e){ send('ERR '+e); }
});
''')
    res=[]
    js.on('message', lambda m,d: res.append(str(m.get('payload', m))))
    js.load(); time.sleep(2.5)
    try: js.unload()
    except Exception: pass
    print('[mmkv]', ' | '.join(res)[:400])

def clean_rows():
    import frida
    out = sh('pidof %s' % PKG).split()
    pid = int(out[0]) if out else 0
    if not pid:
        print('[rows] app not running'); return
    dev = frida.get_device_manager().add_remote_device('127.0.0.1:%s' % os.environ.get('FRIDA_DEV', '27042'))
    sess = dev.attach(pid)
    day = time.strftime('%Y%m%d')
    import datetime
    ms = int(datetime.datetime.strptime(day, '%Y%m%d').timestamp() * 1000)
    js = sess.create_script(r'''
Java.perform(function(){
  try{
    var H=Java.use('com.huawei.hihealthservice.db.helper.HiHealthDBHelper');
    var SC=Java.use('net.zetetic.database.sqlcipher.SQLiteDatabase');
    var db=Java.cast(H.a().getWritableDatabase(), SC);
    var day='__DAY__'; var s=__MS__;
    db.execSQL("delete from hihealth_stat_day where date="+day+" and stat_type in (40002,40003,40004,47101,300002142,300002325,300002182,300002933,300002748,300002907)");
    db.execSQL("delete from sample_point_health where start_time>="+s+" and type_id in (300002382,300002409,300002578)");
    send('rows deleted for '+day);
  }catch(e){ send('ERR '+e); }
});
'''.replace('__DAY__', day).replace('__MS__', str(ms)))
    res=[]
    js.on('message', lambda m,d: res.append(str(m.get('payload', m))))
    js.load(); time.sleep(3)
    try: js.unload()
    except Exception: pass
    print('[rows]', ' | '.join(res)[:400])

def main():
    print('force-stop')
    sh('am force-stop %s' % PKG); time.sleep(2)
    patch_prefs()
    print('start app')
    sh('am start -n %s/.MainActivity' % PKG); time.sleep(15)
    # app 起来后先清 MMKV，再清 DB 行（清完 MMKV 后 daemon 可能把旧值写回 DB，所以顺序：MMKV→rows→重启）
    clean_mmkv()
    clean_rows()
    sh('am force-stop %s' % PKG); time.sleep(2)
    sh('am start -n %s/.MainActivity' % PKG); time.sleep(15)
    print('restart done, pid=', sh('pidof %s' % PKG).strip())
    return 0

if __name__ == '__main__':
    sys.exit(main())
