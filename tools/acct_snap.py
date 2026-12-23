# -*- coding: utf-8 -*-
"""账号快照工具（通过 ADB_SERIAL 选择设备，默认 127.0.0.1:16384）

用法:
  acct_snap.py list                 列出设备上的快照
  acct_snap.py save <tag>           把当前已登录状态打成快照（含 token，恢复后免验证码）
  acct_snap.py restore <tag>        恢复快照并拉起 App
  acct_snap.py info <tag>           读快照里的账号信息（不改设备）
  acct_snap.py clear                彻底清空应用数据（会要求重新登录+验证码，兜底用）
"""
import subprocess, sys, time, re, os

APP_DIR = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'app'))
ADB = os.environ.get('CAMPUS_ADB') or os.path.join(APP_DIR, 'runtime', 'adb.exe')
SER = os.environ.get('ADB_SERIAL') or '127.0.0.1:16384'
PKG = 'com.huawei.health'
TMP = '/data/local/tmp'
DATA = '/data/data'
PCDIR = os.environ.get('CAMPUS_ACCOUNT_DIR') or os.path.normpath(os.path.join(APP_DIR, '..', 'logs', 'account_snapshots'))
KS = '/data/misc/keystore/persistent.sqlite'
PY = os.environ.get('CAMPUS_PY') or os.path.join(APP_DIR, 'runtime', 'python', 'python.exe')
KV_FIX = os.path.join(APP_DIR, 'lib', '_kv_fix.py')

def sh(cmd, t=300, raw=False):
    p = subprocess.run([ADB, '-s', SER, 'shell', cmd], capture_output=True, timeout=t)
    out = p.stdout + p.stderr
    return out if raw else out.decode('utf-8', 'replace')

def log(msg):
    print('[acct] ' + msg, flush=True)

def snap_path(tag):
    return '%s/acct_%s.tar' % (TMP, tag)

def ks_path(tag):
    return '%s/ks_%s.sqlite' % (TMP, tag)

def ks_md5():
    out = sh('md5sum %s 2>/dev/null' % KS)
    m = re.search(r'([0-9a-f]{32})', out)
    return m.group(1) if m else '?'

def ks_backup_current(note='cur'):
    """覆盖 persistent.sqlite 前先留一份当前库（有可能属于别的 App 的 key）。"""
    dst = '%s/ks_%s_%s.sqlite' % (TMP, note, time.strftime('%Y%m%d_%H%M%S'))
    sh('cp %s %s && chmod 644 %s' % (KS, dst, dst))
    log('当前 keystore 已备份: %s (%s)' % (dst, ks_md5()))
    return dst

def list_snaps():
    out = sh("ls -l %s/acct_*.tar 2>/dev/null" % TMP)
    rows = []
    for line in out.splitlines():
        m = re.search(r'\s(\d+)\s+(\S+ \S+)\s+' + re.escape(TMP) + r'/acct_(.+)\.tar$', line)
        if m:
            rows.append((m.group(3), int(m.group(1)), m.group(2)))
    return rows

def uid_of(tag):
    """从快照里读 login_data.xml 的 old_user_id（只读 tar 内单文件）"""
    out = sh("cd %s && rm -rf _peek && mkdir -p _peek && "
             "tar -xf acct_%s.tar -C _peek %s/shared_prefs/login_data.xml 2>/dev/null; "
             "grep -o 'old_user_id[^>]*>[0-9]*' _peek/%s/shared_prefs/login_data.xml 2>/dev/null | head -1" % (TMP, tag, PKG, PKG))
    m = re.search(r'old_user_id[^>]*>(\d+)', out)
    return m.group(1) if m else '?'

def do_save(tag):
    log('force-stop')
    sh("am force-stop %s" % PKG, t=60)
    time.sleep(2)
    log('打包 /data/data/%s -> %s' % (PKG, snap_path(tag)))
    t0 = time.time()
    out = sh("cd %s && tar -cf %s %s" % (DATA, snap_path(tag), PKG))
    if out.strip():
        log('tar: ' + out.strip()[:200])
    sz = sh("stat -c %%s %s 2>/dev/null || ls -l %s" % (snap_path(tag), snap_path(tag)))
    log('耗时 %.1fs  size=%s' % (time.time() - t0, sz.strip()))
    u = uid_of(tag)
    log('快照内账号 uid = %s' % u)
    # 拉一份到 PC
    os.makedirs(PCDIR, exist_ok=True)
    dst = os.path.join(PCDIR, 'acct_%s.tar' % tag)
    log('pull -> %s' % dst)
    p = subprocess.run([ADB, '-s', SER, 'pull', snap_path(tag), dst], capture_output=True, timeout=900)
    if os.path.exists(dst):
        log('PC 副本 %d bytes' % os.path.getsize(dst))
    log('注意：快照里含登录 token，PC 副本请自行保管')
    # keystore 必须成对快照：华为健康 DB 的 dbKey 解密依赖系统 keystore 里的 aliases，
    # 只存 /data/data/<pkg> 时恢复后 alias 已被重建（id 变化），dbKey 解密失败 →
    # DB 打不开（read code 24 / DB code 26），步数显示 '--'。见 2026-12-17 的教训。
    md5 = ks_md5()
    sh('cp %s %s && chmod 644 %s' % (KS, ks_path(tag), ks_path(tag)))
    log('keystore 快照 %s md5=%s' % (ks_path(tag), md5))
    kdst = os.path.join(PCDIR, 'ks_%s.sqlite' % tag)
    subprocess.run([ADB, '-s', SER, 'pull', ks_path(tag), kdst], capture_output=True, timeout=300)
    if os.path.exists(kdst):
        log('PC keystore 副本 %d bytes -> %s' % (os.path.getsize(kdst), kdst))
    sh("am start -n %s/.MainActivity" % PKG, t=60)
    return u

def _pick_ks(tag):
    """恢复用的 keystore：优先 ks_<tag>.sqlite，其次历史旧库 ks_orig.sqlite。"""
    for cand in (ks_path(tag), '%s/ks_orig.sqlite' % TMP):
        if sh('ls %s >/dev/null 2>&1 && echo ok' % cand).strip().endswith('ok'):
            return cand
    return None

def _restore_ks(tag):
    src = _pick_ks(tag)
    if not src:
        log('!! 找不到 keystore 快照（%s 或 ks_orig.sqlite），跳过 keystore 恢复' % ks_path(tag))
        return False
    ks_backup_current('cur')
    log('停 keystore2')
    sh('setprop ctl.stop keystore2; sleep 2; getprop init.svc.keystore2')
    out = sh('cp %s %s && chown keystore:keystore %s && chmod 600 %s && restorecon %s'
             % (src, KS, KS, KS, KS))
    if out.strip():
        log('ks cp: ' + out.strip()[:200])
    log('起 keystore2')
    sh('setprop ctl.start keystore2; sleep 3; getprop init.svc.keystore2')
    log('keystore 已恢复自 %s -> md5=%s' % (src, ks_md5()))
    return True

def do_restore(tag):
    if not tag:
        log('缺 tag')
        return 1
    if not sh("ls %s >/dev/null 2>&1 && echo ok" % snap_path(tag)).strip().endswith('ok'):
        log('设备上没有 %s' % snap_path(tag))
        return 1
    u = uid_of(tag)
    log('恢复快照 %s（账号 %s）' % (tag, u))
    sh("am force-stop %s" % PKG, t=60)
    time.sleep(2)
    # 先恢复 keystore（App 必须在停止状态，否则 DB 句柄还握着旧 key）
    try:
        _restore_ks(tag)
    except Exception as e:
        log('!! keystore 恢复异常: %s' % e)
    log('清空当前应用目录')
    out = sh("rm -rf %s/%s" % (DATA, PKG), t=300)
    if out.strip():
        log('rm: ' + out.strip()[:200])
    log('解包')
    t0 = time.time()
    out = sh("cd %s && tar -xf %s" % (DATA, snap_path(tag)), t=600)
    if out.strip():
        log('tar: ' + out.strip()[:200])
    log('restorecon（SELinux 标签）')
    out = sh("restorecon -R %s/%s" % (DATA, PKG), t=300)
    if out.strip():
        log('restorecon: ' + out.strip()[:200])
    log('解包耗时 %.1fs' % (time.time() - t0))
    log('拉起 App')
    sh("am start -n %s/.MainActivity" % PKG, t=60)
    time.sleep(14)
    if u:
        try:
            r = subprocess.run([PY, KV_FIX, u], capture_output=True, timeout=90,
                               env=dict(os.environ, PYTHONIOENCODING='utf-8'))
            log('KV 写入: %s' % ((r.stdout or b'').decode('utf-8', 'replace').strip()[-300:]))
        except Exception as e:
            log('!! KV 写入异常: %s' % e)
    ok = sh("cd %s/%s && grep -o 'old_user_id[^>]*>[0-9]*' shared_prefs/login_data.xml 2>/dev/null" % (DATA, PKG)).strip()
    log('设备当前 login_data: %s' % (ok or '(空)'))
    log('前台: ' + sh("dumpsys activity activities | grep -m1 topResumedActivity").strip()[:160])
    return 0

def do_clear():
    log('force-stop + pm clear（下次要重新登录，需验证码）')
    sh("am force-stop %s" % PKG, t=60)
    time.sleep(2)
    print(sh("pm clear %s" % PKG, t=120))
    return 0

def main():
    if len(sys.argv) < 2:
        print(__doc__)
        return 2
    cmd = sys.argv[1]
    arg = sys.argv[2] if len(sys.argv) > 2 else None
    sh("adb connect %s" % SER if False else "echo ok", t=30)
    if cmd == 'list':
        rows = list_snaps()
        if not rows:
            print('(无快照)')
        for tag, size, mtime in rows:
            print('%-28s %10.1f MB  %s  账号:%s' % (tag, size / 1048576.0, mtime, uid_of(tag)))
        return 0
    if cmd == 'save':
        do_save(arg or time.strftime('%m%d_%H%M%S'))
        return 0
    if cmd == 'restore':
        return do_restore(arg)
    if cmd == 'info':
        if not arg:
            print('缺 tag'); return 2
        print('账号 uid = %s' % uid_of(arg))
        return 0
    if cmd == 'clear':
        return do_clear()
    print(__doc__)
    return 2

if __name__ == '__main__':
    sys.exit(main())
