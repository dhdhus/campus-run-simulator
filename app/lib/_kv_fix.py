# -*- coding: utf-8 -*-
"""写 KeyValDb 的 user_id / is_browse_mode_or_not / device_type（Frida attach）。

用法: _kv_fix.py <uid> [--check]
多实例: ADB_SERIAL 指定设备（默认 127.0.0.1:16384），
        FRIDA_DEV 指定宿主机侧 frida remote（默认 127.0.0.1:27042）。
退出码 0 成功/检查通过，1 失败。
"""
import os
import subprocess
import sys
import time

ADB = os.environ.get('CAMPUS_ADB') or os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'runtime', 'adb.exe')
SER = os.environ.get('ADB_SERIAL') or '127.0.0.1:16384'
FRIDA_DEV = os.environ.get('FRIDA_DEV') or '127.0.0.1:27042'
try:
    FRIDA_HOST_PORT = int(FRIDA_DEV.rsplit(':', 1)[1])
except Exception:
    FRIDA_HOST_PORT = 27042


def sh(c, t=40):
    p = subprocess.run([ADB, '-s', SER, 'shell', c], capture_output=True, timeout=t)
    return p.stdout.decode('utf-8', 'ignore') + p.stderr.decode('utf-8', 'ignore')


def main():
    check = '--check' in sys.argv[1:]
    pos = [x for x in sys.argv[1:] if not x.startswith('--')]
    uid = pos[0] if pos else ''
    if not uid:
        print('ERR no uid')
        return 1
    if 'frida-server' not in sh('ps -A | grep frida-server'):
        if check:
            print('ERR frida-server not running on ' + SER)
            return 1
        sh('nohup /data/local/tmp/frida-server > /data/local/tmp/frida.log 2>&1 &')
        time.sleep(4)
    if 'frida-server' not in sh('ps -A | grep frida-server'):
        print('ERR frida-server not running on ' + SER)
        return 1
    subprocess.run([ADB, '-s', SER, 'forward', 'tcp:%d' % FRIDA_HOST_PORT, 'tcp:27042'],
                   capture_output=True, timeout=20)
    out = sh('pidof com.huawei.health')
    parts = out.split()
    if not parts:
        print('ERR app not running on ' + SER)
        return 1
    pid = int(parts[0])
    import frida
    dev = frida.get_device_manager().add_remote_device(FRIDA_DEV)
    sess = dev.attach(pid)
    res = []
    js = sess.create_script(r'''
Java.perform(function(){
  try{
    var ctx=Java.use('android.app.ActivityThread').currentApplication().getApplicationContext();
    var KV=Java.use('health.compact.a.KeyValDbManager').d(ctx);
    if (!__CHECK__) {
      KV.a('user_id','__UID__');
      KV.a('is_browse_mode_or_not','false');
      KV.a('device_type','3');
    }
    send('uid=['+KV.c('user_id')+'] browse=['+KV.c('is_browse_mode_or_not')+'] device_type=['+KV.c('device_type')+']');
  }catch(e){ send('ERR '+e); }
});
'''.replace('__UID__', uid).replace('__CHECK__', 'true' if check else 'false'))
    js.on('message', lambda m, d: res.append(str(m.get('payload', m))))
    js.load()
    time.sleep(2.0)
    try:
        js.unload()
    except Exception:
        pass
    print(('kv_check:' if check else 'kv_fix:'), ' | '.join(res))
    return 0 if any('browse=[false]' in r and ('uid=[' + uid + ']') in r
                    and 'device_type=[3]' in r for r in res) else 1


if __name__ == '__main__':
    sys.exit(main())
