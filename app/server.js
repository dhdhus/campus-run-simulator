const http = require("http");
const crypto = require("crypto");
const { execSync, exec, execFile, execFileSync, spawn } = require("child_process");
const fs = require("fs");
const path = require("path");

const PORT = Number(process.env.PORT) || 3000;
const HOST = process.env.CAMPUS_HOST || "127.0.0.1";
if (!/^(127\.0\.0\.1|localhost|::1)$/i.test(HOST)) {
    console.error("[REFUSE] 控制服务只允许监听本机回环地址，拒绝 CAMPUS_HOST=" + HOST);
    process.exit(8);
}
const OPEN_BROWSER = process.env.CAMPUS_NO_BROWSER !== "1";
const UPDATE_INTERVAL = 1000;
const PUBLIC_DIR = path.join(__dirname, "public");

// 本地 API 会话令牌：启动器在一次运行中生成并注入；手工启动时每进程随机生成。
// 令牌只通过 URL fragment 交给浏览器（fragment 不发送到服务器），API 要求请求头。
const API_TOKEN = process.env.CAMPUS_API_TOKEN || crypto.randomBytes(32).toString("base64url");
if (API_TOKEN.length < 32 || API_TOKEN.length > 256) {
    console.error("[REFUSE] CAMPUS_API_TOKEN 长度必须在 32..256 个字符之间");
    process.exit(8);
}
const API_TOKEN_DIGEST = crypto.createHash("sha256").update(API_TOKEN, "utf8").digest();
function apiTokenValid(value) {
    if (typeof value !== "string" || value.length < 32 || value.length > 256) return false;
    const got = crypto.createHash("sha256").update(value, "utf8").digest();
    return crypto.timingSafeEqual(API_TOKEN_DIGEST, got);
}
const LOOPBACK_PORTS = Array.from(new Set([PORT].concat(Array.from({ length: 8 }, function (_, i) { return 3000 + i; }))));
const ALLOWED_HOSTS = new Set();
const ALLOWED_ORIGINS = new Set();
LOOPBACK_PORTS.forEach(function (p) {
    ["127.0.0.1", "localhost", "[::1]"].forEach(function (name) {
        ALLOWED_HOSTS.add(name + ":" + p);
        ALLOWED_ORIGINS.add("http://" + name + ":" + p);
    });
});
function browserUrl(port, token) {
    const host = HOST.indexOf(":") >= 0 ? "[" + HOST + "]" : HOST;
    return "http://" + host + ":" + port + "/#token=" + token;
}

const RUNTIME_DIR = path.join(__dirname, "runtime");
const MUMU_CLI = process.env.CAMPUS_MUMU_CLI || "";
const MUMU_ADB = process.env.CAMPUS_ADB || path.join(RUNTIME_DIR, "adb.exe");
// 多开支持：每个实例起一份 server.js，用环境变量区分。
//   CAMPUS_VM_INDEX   MuMu 实例序号（0,1,2...）
//   CAMPUS_ADB_PORT   该实例的 adb 端口，不填按 16384+32*index 推
//   CAMPUS_ADB_SERIAL 直接指定 serial，优先于上面两项
//   PORT              HTTP 端口（每实例必须不同）
//   CAMPUS_SETTINGS   设置文件名，默认 vm0 用 settings.json，其余 settings.<n>.json
const VM_INDEX  = Number(process.env.CAMPUS_VM_INDEX || 0);
// 实例白名单由启动器根据 config/campusrun.json 的 instances 注入。
const ALLOWED_VM = (process.env.CAMPUS_ALLOWED_VMS || "0")
    .split(",").map(function (s) { return Number(s.trim()); })
    .filter(function (n) { return Number.isInteger(n) && n >= 0 && n < 8; });
if (ALLOWED_VM.indexOf(VM_INDEX) < 0) {
    console.error("[REFUSE] CAMPUS_VM_INDEX=" + VM_INDEX + " 不在白名单 " + JSON.stringify(ALLOWED_VM) + " 内。");
    process.exit(9);
}
const ADB_SERIAL = process.env.CAMPUS_ADB_SERIAL
    || ("127.0.0.1:" + (Number(process.env.CAMPUS_ADB_PORT) || (16384 + 32 * VM_INDEX)));
const INSTANCE_TAG = VM_INDEX ? ("vm" + VM_INDEX) : "vm0";
let connected = false;
let deviceName = null, devicePlatform = null;
// GPS 校准偏移：mumu-cli location 通道时代用来补 MuMu 的固定偏差；
// 现在注入走 cmd location providers（WGS84 直灌），不再需要偏移，置 0。
const CALIB_LAT = 0.0;
const CALIB_LON = 0.0;
const CODON_PKG = "com.huawei.health";
const CODON_DB = "/data/data/com.codoon.gps/databases/Sports.db";

// 一条龙脚本（WebUI 的「本实例一条龙」调它）
const PYTHON  = process.env.CAMPUS_PY  || path.join(RUNTIME_DIR, "python", "python.exe");
const RUNNER  = process.env.CAMPUS_RUNNER || path.join(__dirname, "lib", "run_mm.py");
const KV_FIX  = process.env.CAMPUS_KV_FIX || path.join(__dirname, "lib", "_kv_fix.py");
const FRIDA_PORT = 27042 + VM_INDEX;
const MAX_VM  = 8;              // 兄弟实例探测范围：3000 .. 3000+MAX_VM-1


// 通用异步 exec（同样带硬超时兜底，为什么不用同步见下面 adbExec 的注释）
function runCmd(file, args, timeout, extraEnv) {
    return new Promise(function (resolve) {
        var done = false;
        var child;
        var finish = function (v) { if (done) return; done = true; resolve(v); };
        try {
            child = execFile(file, args, {
                encoding: "utf8", timeout: timeout || 8000, killSignal: "SIGKILL",
                windowsHide: true, maxBuffer: 8 * 1024 * 1024,
                env: Object.assign({}, process.env, extraEnv || {})
            }, function (err, stdout, stderr) {
                if (err) { finish({ ok: false, err: err, out: String(stdout || ""), errout: String(stderr || "") }); }
                else { finish({ ok: true, out: String(stdout || ""), errout: String(stderr || "") }); }
            });
        } catch (e) {
            finish({ ok: false, err: e, out: "", errout: String(e && e.message || e) });
            return;
        }
        var killer = setTimeout(function () {
            try { if (child && child.pid) child.kill("SIGKILL"); } catch (e) {}
            finish({ ok: false, err: new Error("timeout"), out: "", errout: "" });
        }, (timeout || 8000) + 3000);
        if (killer.unref) killer.unref();
        child.on("error", function (e) {
            try { clearTimeout(killer); } catch (x) {}
            finish({ ok: false, err: e, out: "", errout: String(e && e.message || e) });
        });
    });
}

async function connectDevice(quiet) {
    var wasConnected = connected;
    var wasName = deviceName;
    try {
        var r = await runCmd(MUMU_CLI, ["info", "--vmindex", String(VM_INDEX)], 6000);
        if (!r.ok) throw new Error(r.errout || "mumu-cli 执行失败");
        var info = JSON.parse(r.out);
        // player_state 是模拟器进程的状态，is_android_started 才是"安卓系统起来了"。
        // 刚克隆/刚开机时 player_state 可能已经是 start_finished，但 Android 还在启动，
        // 这时 adb 连上去 shell 会回 offline，后面的 adb root / test provider 全会失败。
        var ready = info.player_state === "start_finished" && info.is_android_started !== false;
        if (!ready) {
            if (!quiet) log("WARN", "MuMu 未处于运行状态（player_state=" + (info.player_state || "unknown")
                + " / is_android_started=" + (info.is_android_started === undefined ? "?" : info.is_android_started)
                + "），请先启动模拟器");
            connected = false;
            return false;
        }
        await runCmd(MUMU_ADB, ["connect", ADB_SERIAL], 6000);
        // 连上了还要确认 shell 能回话，否则是"半就绪"
        var ping = await runCmd(MUMU_ADB, ["-s", ADB_SERIAL, "shell", "echo", "ok"], 8000);
        if (!ping.ok || String(ping.out).indexOf("ok") < 0) {
            connected = false;
            if (!quiet) log("WARN", "模拟器 " + (info.name || "") + " 已开机但 adb 还没就绪（" + ADB_SERIAL + "），稍后重试");
            return false;
        }
        connected = true;
        deviceName = info.name || "MuMu";
        devicePlatform = "Android " + (info.android_version || "?");
        if (!wasConnected) {
            broadcast({ type: "connection", connected: true, device: deviceName, platform: devicePlatform });
            log("INFO", "已连接MuMu: " + deviceName + " (" + devicePlatform + ")");
        }
        return true;
    } catch (e) {
        if (!quiet || wasConnected) log("ERROR", "未找到 MuMu 模拟器（请确认已安装，或 mumu-cli 路径是否正确）");
    }
    connected = false;
    deviceName = null;
    devicePlatform = null;
    if (wasConnected || wasName) {
        broadcast({ type: "connection", connected: false });
        log("WARN", "与 MuMu 的连接已断开");
    }
    return false;
}

// GCJ-02 to WGS-84 converter (iterative method)
function gcj02ToWgs84(gcjLat, gcjLon) {
    const PI = Math.PI;
    const a = 6378245.0;
    const ee = 0.00669342162296594323;

    function transformLat(x, y) {
        var ret = -100.0 + 2.0 * x + 3.0 * y + 0.2 * y * y + 0.1 * x * y + 0.2 * Math.sqrt(Math.abs(x));
        ret += (20.0 * Math.sin(6.0 * x * PI) + 20.0 * Math.sin(2.0 * x * PI)) * 2.0 / 3.0;
        ret += (20.0 * Math.sin(y * PI) + 40.0 * Math.sin(y / 3.0 * PI)) * 2.0 / 3.0;
        ret += (160.0 * Math.sin(y / 12.0 * PI) + 320 * Math.sin(y * PI / 30.0)) * 2.0 / 3.0;
        return ret;
    }

    function transformLon(x, y) {
        var ret = 300.0 + x + 2.0 * y + 0.1 * x * x + 0.1 * x * y + 0.1 * Math.sqrt(Math.abs(x));
        ret += (20.0 * Math.sin(6.0 * x * PI) + 20.0 * Math.sin(2.0 * x * PI)) * 2.0 / 3.0;
        ret += (20.0 * Math.sin(x * PI) + 40.0 * Math.sin(x / 3.0 * PI)) * 2.0 / 3.0;
        ret += (150.0 * Math.sin(x / 12.0 * PI) + 300.0 * Math.sin(x / 30.0 * PI)) * 2.0 / 3.0;
        return ret;
    }

    var wgsLat = gcjLat;
    var wgsLon = gcjLon;
    for (var i = 0; i < 5; i++) {
        var dLat = transformLat(wgsLon - 105.0, wgsLat - 35.0);
        var dLon = transformLon(wgsLon - 105.0, wgsLat - 35.0);
        var radLat = wgsLat / 180.0 * PI;
        var magic = Math.sin(radLat);
        magic = 1 - ee * magic * magic;
        var sqrtMagic = Math.sqrt(magic);
        dLat = (dLat * 180.0) / ((a * (1 - ee)) / (magic * sqrtMagic) * PI);
        dLon = (dLon * 180.0) / (a / sqrtMagic * Math.cos(radLat) * PI);
        wgsLat = gcjLat - dLat;
        wgsLon = gcjLon - dLon;
    }
    return { lat: wgsLat, lon: wgsLon };
}


// 异步注入: mumu-cli 单次调用可能要几百毫秒，用同步调用会卡住整个事件循环（SSE 推送、页面都跟着顿）
let gpsBusy = false, gpsFailCount = 0, gpsLastWarn = 0, gpsOkCount = 0;
let gpsPrimed = false;

// ---------------------------------------------------------------------------
// adb 执行器（异步 + 硬超时 + 单并发闸门）
//
// 为什么不能用 execFileSync：
//   Windows 上 adb.exe 会把 stdout/stderr 句柄交给常驻的 adb server 进程。
//   adb.exe 自己退出了，但管道仍被 server 持有 → execFileSync 等 EOF 等不到，
//   timeout 也救不回来（超时逻辑在 JS 侧，进程本身已"退"了不会杀）。
//   结果就是整个 Node 事件循环永久阻塞：HTTP 全超时、SSE 断流、一条龙 rc=null。
//   → 全部改为异步 execFile（异步版超时会真正 kill），并用闸门限制并发，避免堆积。
// ---------------------------------------------------------------------------
var adbQueue = [];
var adbRunning = 0;
var ADB_MAX_CONCURRENT = 6;

function adbExec(args, timeout) {
    return new Promise(function (resolve) {
        var done = false;
        var child;
        var finish = function (out) {
            if (done) return;
            done = true;
            resolve(String(out == null ? "" : out));
        };
        try {
            child = execFile(MUMU_ADB, ["-s", ADB_SERIAL].concat(args), {
                encoding: "utf8",
                timeout: timeout || 8000,
                killSignal: "SIGKILL",
                windowsHide: true,
                maxBuffer: 8 * 1024 * 1024
            }, function (err, stdout, stderr) {
                finish(String(stdout || "") + String(stderr || "") + (err && !stdout && !stderr ? String(err.message || "") : ""));
            });
        } catch (e) {
            finish(String(e && e.message || e));
            return;
        }
        // 双保险：即使回调不来，也一定会在这个时间点解挂，绝不让调用方永远等下去
        var hard = (timeout || 8000) + 3000;
        var killer = setTimeout(function () {
            try { if (child && child.pid) child.kill("SIGKILL"); } catch (e) {}
            finish("");
        }, hard);
        if (killer.unref) killer.unref();
        child.on("error", function (e) { try { clearTimeout(killer); } catch (x) {} finish(String(e && e.message || e)); });
    });
}

function adbGate(fn) {
    return new Promise(function (resolve) {
        var run = function () {
            adbRunning++;
            Promise.resolve()
                .then(fn)
                .then(function (v) { resolve(v); })
                .catch(function () { resolve(""); })
                .then(function () {
                    adbRunning--;
                    var next = adbQueue.shift();
                    if (next) next();
                });
        };
        if (adbRunning < ADB_MAX_CONCURRENT) run();
        else adbQueue.push(run);
    });
}

function sh(cmd, timeout) {
    return adbGate(function () { return adbExec(["shell", cmd], timeout); });
}

// 同步捕获：绝不能用 stdio:"pipe"。
// Windows 上 adb.exe 会把 stdout/stderr 句柄继承给常驻 adb server 子进程，
// adb.exe 退出了管道却还被 server 持有 → execFileSync 等 EOF 永远等不到，
// timeout 也不行（超时判断在 JS 侧，进程早"退"了没得杀）→ 整个事件循环冻结。
// 改成把 stdout/stderr 直接重定向到临时文件，只等进程退出，不碰管道。
var adbTmpSeq = 0;
function adbSyncCapture(fullArgs, timeout) {
    var tmp = path.join(process.env.TEMP || ".", "campus_adb_" + process.pid + "_" + (adbTmpSeq++) + ".txt");
    var fd = null;
    try {
        fd = fs.openSync(tmp, "w");
        execFileSync(MUMU_ADB, fullArgs, { stdio: ["ignore", fd, fd], timeout: timeout || 8000 });
    } catch (e) {
        // 命令失败/超时也把已写入的内容读出来，别吞诊断信息
    } finally {
        if (fd !== null) { try { fs.closeSync(fd); } catch (e2) {} }
    }
    var out = "";
    try { out = fs.readFileSync(tmp, "utf8"); } catch (e3) { out = ""; }
    try { fs.unlinkSync(tmp); } catch (e4) {}
    return out;
}

// 兼容旧调用名：同步版只在进程启动阶段用（那时还没有 HTTP 流量），
// 运行期一律走上面的异步 sh()。
function shOutSync(cmd) {
    return adbSyncCapture(["-s", ADB_SERIAL, "shell", cmd], 8000);
}

function sleep(ms) {
    return new Promise(function (r) { setTimeout(r, ms); });
}

// 克隆出来的实例 adbd 默认是 uid=2000，`cmd location providers` 会抛
//   java.lang.SecurityException: android from uid 2000 not allowed to perform MOCK_LOCATION
// 所以每实例的 server 启动后必须自己 adb root 一次（实例 0 之前手动 root 过，克隆体没有）
let adbRooted = false;
let adbRooting = null;

async function ensureAdbRoot() {
    if (adbRooted) return true;
    if (adbRooting) return adbRooting;          // 并发调用只跑一次
    adbRooting = (async function () {
        try {
            var id = await sh("id", 6000);
            if (/uid=0/.test(id)) { adbRooted = true; return true; }
            await adbGate(function () { return adbExec(["root"], 12000); });
            await adbGate(function () { return adbExec(["wait-for-device"], 15000); });
            for (var i = 0; i < 12; i++) {
                await sleep(800);                    // 异步等待，不再忙等卡死事件循环
                id = await sh("id", 6000);
                if (/uid=0/.test(id)) {
                    adbRooted = true;
                    log("INFO", "adb root 成功: " + ADB_SERIAL);
                    return true;
                }
            }
            log("WARN", "adb root 失败（" + ADB_SERIAL + "），坐标注入会被 MOCK_LOCATION 拒绝");
        } catch (e) {
            log("WARN", "adb root 异常: " + (e && e.message || e));
        }
        return adbRooted;
    })();
    try { return await adbRooting; } finally { adbRooting = null; }
}

// 确保 gps / network 两个 test provider 都存在且 enabled。
// Nemu 的 gps provider 出厂不是 test provider，必须显式 add-test-provider 才能灌 mock 坐标，
// 否则 set-test-provider-location 会抛 IllegalArgumentException，坐标永远停在模拟器出厂点。
async function allowMockLocation() {
    // Android 15 的 appops android:mock_location 默认 deny：test provider 灌坐标一路成功，
    // 但 App 的 LocationManager 会把这些 mock 坐标丢掉 → 地图停在模拟器出厂点、距离恒 0.00。
    // 必须对目标包单独 allow（以及老的 secure.mock_location 开关）。
    await sh("appops set " + CODON_PKG + " android:mock_location allow", 6000);
    await sh("settings put secure mock_location 1", 6000);
    var out = await sh("appops get " + CODON_PKG + " android:mock_location", 6000);
    if (!/allow/.test(out)) log("WARN", "mock_location 放行失败: " + String(out).trim().slice(0, 80));
}

async function ensureTestProviders() {
    await ensureAdbRoot();
    await allowMockLocation();
    var list = [["gps", "--supportsAltitude --supportsSpeed --supportsBearing"],
                ["network", "--supportsAltitude --supportsSpeed --supportsBearing"]];
    for (var i = 0; i < list.length; i++) {
        var name = list[i][0], flags = list[i][1];
        var out = await sh("cmd location providers set-test-provider-enabled " + name + " true", 6000);
        if (/IllegalArgumentException|not a test provider|Error/.test(out)) {
            // 已存在但标记不对时，先摘掉再重建
            await sh("cmd location providers remove-test-provider " + name, 6000);
            await sh("cmd location providers add-test-provider " + name + " " + flags, 6000);
            await sh("cmd location providers set-test-provider-enabled " + name + " true", 6000);
            log("INFO", "已重建 test provider: " + name);
        }
    }
    return true;
}

async function pushMockLocation(lat, lon) {
    var loc = lat.toFixed(7) + "," + lon.toFixed(7);
    await sh("cmd location providers set-test-provider-location gps --location " + loc + " --accuracy 5", 6000);
    await sh("cmd location providers set-test-provider-location network --location " + loc + " --accuracy 12", 6000);
}

function injectGPS(lat, lon, done) {
    if (!isFinite(lat) || !isFinite(lon)) { if (typeof done === "function") done(false); return; }
    if (gpsBusy) {                      // 上一条还没回来，这一帧直接丢掉，避免排队堆积
        if (typeof done === "function") done(false);
        return;
    }
    gpsBusy = true;
    var cmd = "cmd location providers set-test-provider-location gps --location "
            + lat.toFixed(7) + "," + lon.toFixed(7) + " --accuracy 5";
    // 走统一执行器：硬超时 + 并发闸门，不会因为 adb 管道不关把事件循环拖死
    sh(cmd, 4000).then(function (out) {
        gpsBusy = false;
        if (/not a test provider|IllegalArgumentException/.test(out)) {
            // 自愈：provider 丢了就重建再灌一次（异步，不再阻塞事件循环）
            ensureTestProviders()
                .then(function () { return pushMockLocation(lat, lon); })
                .catch(function () {})
                .then(function () {
                    gpsOkCount++;
                    if (typeof done === "function") done(true);
                });
            return;
        }
        var bad = /Exception|Error|error:/.test(out);
        if (bad) {
            gpsFailCount++;
            var now = Date.now();
            if (now - gpsLastWarn > 15000) {   // 失败别刷屏，15 秒最多提示一次
                gpsLastWarn = now;
                log("WARN", "GPS 注入失败（累计 " + gpsFailCount + " 次）: " + String(out).split("\n")[0]);
            }
        } else {
            if (gpsFailCount > 0) log("INFO", "GPS 注入已恢复");
            gpsFailCount = 0;
            gpsOkCount++;
        }
        if (typeof done === "function") done(!bad);
    });
}

// ============ 咕咚本地记录修改 ============
// 这几个都是同步的（极少调用，且都在一次 HTTP 请求内），统一走 adbSyncCapture，
// 避免 execFileSync + stdio pipe 在 Windows 上把事件循环冻死。
function adbShellArgs(args) {
    return adbSyncCapture(["-s", ADB_SERIAL, "shell"].concat(args), 10000).trim();
}

function sqliteQuery(sql) {
    const out = adbSyncCapture(["-s", ADB_SERIAL, "shell", "/system/bin/sqlite3 -json " + CODON_DB + " " + JSON.stringify(sql)], 10000).trim();
    return out || "[]";
}

function sqliteExec(sql) {
    return adbSyncCapture(["-s", ADB_SERIAL, "shell", "/system/bin/sqlite3 " + CODON_DB + " " + JSON.stringify(sql)], 10000).trim();
}

function patchCheatchecking(sportId, totalSteps) {
    try {
        const rows = JSON.parse(sqliteQuery("SELECT rowid AS rid FROM cheatchecking WHERE sportsid=" + sportId + " ORDER BY rid;"));
        if (!rows || !rows.length) return;
        const n = rows.length;
        const base = Math.floor(totalSteps / n);
        let remain = totalSteps - base * n;
        for (let i = 0; i < n; i++) {
            const stepVal = i === n - 1 ? base + remain : base;
            sqliteExec("UPDATE cheatchecking SET steps=" + stepVal + ", valid=1 WHERE rowid=" + rows[i].rid + ";");
        }
        log("INFO", "已同步步数到本地防作弊明细表");
    } catch (e) {
        log("WARN", "同步步数明细失败: " + e.message);
    }
}

// App 是否真的在记录：注入的坐标只有在 App 处于跑步页时才被累计。
// App 停在暂停/未开始界面时，坐标照常每秒在动，但它不累计距离 —— 看起来就像"点了没反应"。
const RUN_ACTIVITY = process.env.CAMPUS_RUN_ACT || "com.huawei.healthcloud.plugintrack.ui.activity.TrackMainMapActivity";
let codonCache = { at: 0, value: null };
function getCodoonStatus(done) {
    const now = Date.now();
    if (codonCache.value && now - codonCache.at < 2000) return done(codonCache.value);
    if (!connected) {
        return done({ checked: false, installed: false, onRunScreen: false, hint: "未连接模拟器" });
    }
    const cmd = "echo @@PM; pm list packages " + CODON_PKG + "; echo @@ACT; dumpsys activity activities | grep -m1 topResumedActivity";
    execFile(MUMU_ADB, ["-s", ADB_SERIAL, "shell", cmd], { encoding: "utf8", timeout: 6000, windowsHide: true, maxBuffer: 8 * 1024 * 1024 }, function (err, stdout) {
        let st;
        if (err) {
            st = { checked: false, installed: false, onRunScreen: false, hint: "读取 App 状态失败: " + String(err.message || "").split("\n")[0] };
        } else {
            const out = String(stdout || "");
            const installed = out.indexOf("package:" + CODON_PKG) >= 0;
            const actPart = out.indexOf("@@ACT") >= 0 ? out.slice(out.indexOf("@@ACT")) : "";
            const foreground = actPart.indexOf(CODON_PKG + "/") >= 0;
            const onRunScreen = foreground && actPart.indexOf(RUN_ACTIVITY) >= 0;
            let hint;
            if (!installed) hint = "模拟器里没装 " + CODON_PKG;
            else if (onRunScreen) hint = "App 正处于跑步界面";
            else if (foreground) hint = "App 在前台，但不在跑步界面";
            else hint = "App 不在前台，请先在 App 里点「户外跑步」";
            st = { checked: true, installed: installed, foreground: foreground, onRunScreen: onRunScreen, hint: hint };
        }
        codonCache = { at: Date.now(), value: st };
        done(st);
    });
}

function patchCodoonRecord(params) {
    if (!connected) return { success: false, error: "请先连接模拟器" };
    if (!params || !params.enabled) return { success: false, error: "该功能未开启，请先勾选启用修改" };
    if (!ensureRoot()) {
        return { success: false, error: "模拟器没有 root 权限，无法写入咕咚数据库：请在 MuMu 设置 → 其他 里打开 ROOT 权限并重启模拟器" };
    }
    try {
        const backupPath = "/data/local/tmp/Sports.db.bak_" + Date.now();
        adbShellArgs(["cp", CODON_DB, backupPath]);
        adbShellArgs(["am", "force-stop", CODON_PKG]);
        log("INFO", "已停止咕咚并备份数据库: " + backupPath);

        let rows = JSON.parse(sqliteQuery("SELECT id,distance,totaltime FROM gpsmain WHERE isupload=0 ORDER BY id DESC LIMIT 1;"));
        if (!rows || !rows.length) {
            log("WARN", "没有未上传记录，改为修改最新一条跑步记录");
            rows = JSON.parse(sqliteQuery("SELECT id,distance,totaltime FROM gpsmain ORDER BY id DESC LIMIT 1;"));
        }
        if (!rows || !rows.length) return { success: false, error: "未找到跑步记录" };
        const rec = rows[0];
        const sportId = Number(rec.id);
        const distanceM = Number(rec.distance) * 1000;
        const durationMin = (Number(rec.totaltime) || 0) / 60000;

        const stride = Number(params.stride) || 1.05;
        let steps = parseInt(params.steps) || 0;
        if (steps <= 0) steps = Math.max(1, Math.round(distanceM / stride));
        let cadence = parseInt(params.cadence) || 0;
        if (cadence <= 0 && durationMin > 0) cadence = Math.round(steps / durationMin);
        if (cadence <= 0) cadence = 170;
        const maxCadence = Math.min(240, cadence + 10 + Math.floor(Math.random() * 6));
        const actualStride = steps > 0 ? distanceM / steps : 0;

        sqliteExec("UPDATE gpsmain SET total_step=" + steps + ", average_step_cadence=" + cadence + ", max_step_cadence=" + maxCadence + " WHERE id=" + sportId + ";");
        patchCheatchecking(sportId, steps);

        // 写完必须读回确认，否则"成功了"可能只是 sqlite 静默失败
        let check = [];
        try {
            check = JSON.parse(sqliteQuery("SELECT total_step,average_step_cadence FROM gpsmain WHERE id=" + sportId + ";"));
        } catch (e) { check = []; }
        const got = check && check[0] ? Number(check[0].total_step) : NaN;
        if (got !== steps) {
            return { success: false, error: "写入未生效（读回步数为 " + (isNaN(got) ? "空" : got) + "），数据库备份在 " + backupPath };
        }

        log("INFO", "已写入咕咚记录 id=" + sportId + "：步数=" + steps + "，步频=" + cadence + " 步/分，步幅≈" + actualStride.toFixed(3) + " 米");
        try {
            adbShellArgs(["monkey", "-p", CODON_PKG, "-c", "android.intent.category.LAUNCHER", "1"]);
            log("INFO", "已重新拉起咕咚，记录列表下拉刷新即可看到");
        } catch (e) {
            log("WARN", "重新打开咕咚失败，请手动点开 App");
        }
        return { success: true, id: sportId, steps: steps, cadence: cadence, stride: actualStride, backupPath: backupPath };
    } catch (e) {
        log("ERROR", "修改咕咚本地记录失败: " + e.message);
        return { success: false, error: e.message };
    }
}

// ============ 系统时间设置 ============
function dateToPOSIX(dateStr, timeStr) {
    // dateStr: "2026-08-20", timeStr: "18:30" -> "082018302026.00"
    if (!dateStr) return null;
    var parts = dateStr.split("-");
    if (parts.length !== 3) return null;
    var mo = parts[1], d = parts[2], y = parts[0];
    var h = "00", mi = "00";
    if (timeStr) {
        var tp = timeStr.split(":");
        if (tp.length >= 1) h = tp[0];
        if (tp.length >= 2) mi = tp[1];
    }
    return mo + d + h + mi + y + ".00";
}

// ---- 时间设置工具（root 只获取一次 + 读回校验 + 失败回滚）----
var rootReady = false;
function adbShellStr(args) {
    return adbSyncCapture(["-s", ADB_SERIAL, "shell"].concat(args), 8000).trim();
}
function adbSetAutoTime(on) {
    return adbShellStr(["settings", "put", "global", "auto_time", on ? "1" : "0"]);
}
function ensureRoot() {
    if (rootReady) return true;
    try {
        var out = adbSyncCapture(["-s", ADB_SERIAL, "root"], 8000) || "";
        adbSyncCapture(["-s", ADB_SERIAL, "wait-for-device"], 20000);
        var id = adbShellStr(["id"]);
        rootReady = /uid=0/.test(id);
        if (rootReady) log("INFO", "已获得模拟器 root 权限");
        else log("WARN", "模拟器无 root 权限（当前 " + id + "）：请在 MuMu 设置→其他 中开启 ROOT 权限并重启模拟器，否则无法修改系统时间");
        if (/cannot run as root/.test(out)) log("WARN", out.trim());
    } catch (e) {
        rootReady = false;
        log("WARN", "获取 root 权限失败: " + e.message);
    }
    return rootReady;
}
// 必须另起一条命令读回: date <SET> 即使设置失败，stdout 也会打印你请求的那个时间
function readDeviceDate() {
    return adbShellStr(["date", "+%Y-%m-%dT%H:%M"]);
}
function normalizeTime(timeStr) {
    var m = /^(\d{1,2}):(\d{1,2})/.exec(String(timeStr == null ? "" : timeStr));
    if (!m) return "00:00";
    return ("0" + m[1]).slice(-2) + ":" + ("0" + m[2]).slice(-2);
}
function setSystemTime(dateStr, timeStr) {
    if (!/^\d{4}-\d{2}-\d{2}$/.test(String(dateStr || ""))) return { success: false, error: "日期格式错误" };
    var posix = dateToPOSIX(dateStr, timeStr);
    if (!posix) return { success: false, error: "日期格式错误" };
    var want = dateStr + "T" + normalizeTime(timeStr);
    if (!ensureRoot()) return { success: false, error: "模拟器没有 root 权限，无法修改系统时间（MuMu 设置→其他→ROOT权限，开启后重启模拟器）" };
    try {
        adbSetAutoTime(false);
        adbShellStr(["date", posix]);
        var actual = readDeviceDate();
        if (actual !== want) {
            try { adbSetAutoTime(true); } catch (e2) {}
            log("ERROR", "系统时间未生效: 期望 " + want + "，设备当前为 " + actual);
            return { success: false, error: "系统时间未生效（设备当前为 " + actual + "），请检查 MuMu 的 ROOT 权限" };
        }
        customTimeApplied = true;
        log("INFO", "系统时间已设置为: " + dateStr + " " + normalizeTime(timeStr) + "（已读回校验）");
        return { success: true };
    } catch (e) {
        try { adbSetAutoTime(true); } catch (e2) {}
        log("ERROR", "设置系统时间失败: " + e.message);
        return { success: false, error: e.message };
    }
}

// 启动兜底: 上次异常退出可能留下 auto_time=0（模拟器不再自动对时），这里纠正回来
function checkAutoTimeOnStart() {
    try {
        var v = adbShellStr(["settings", "get", "global", "auto_time"]);
        if (v === "0") {
            adbSetAutoTime(true);
            log("WARN", "检测到上次遗留的 auto_time=0，已恢复模拟器自动对时");
        }
    } catch (e) {}
}

function restoreSystemTime() {
    var now = new Date();
    var y = now.getFullYear(), mo = String(now.getMonth()+1).padStart(2,"0");
    var d = String(now.getDate()).padStart(2,"0");
    var h = String(now.getHours()).padStart(2,"0");
    var mi = String(now.getMinutes()).padStart(2,"0");
    var posix = mo + d + h + mi + y + ".00";
    var want = y + "-" + mo + "-" + d + "T" + h + ":" + mi;
    try {
        adbSetAutoTime(true);            // 先打开自动对时: 即使下面写时间失败，系统也会自己校准
        adbShellStr(["date", posix]);
        customTimeApplied = false;
        log("INFO", "已恢复真实时间: " + now.toLocaleString("zh-CN"));
        setTimeout(function () {
            try {
                var actual = readDeviceDate();
                if (actual !== want) log("WARN", "时间校验: 设备当前为 " + actual + "（期望 " + want + "），若未自动同步请在 MuMu 中检查自动对时");
            } catch (e5) {}
        }, 3000);
        return { success: true };
    } catch(e) {
        customTimeApplied = false;
        log("ERROR", "恢复时间失败: " + e.message);
        return { success: false, error: e.message };
    }
}

// ============ Simulator ============
// 支持的路线类型（椭圆已下线；旧的 settings.json 里若还留着会在这里被挡掉）
const ROUTE_TYPES = ["track_400", "track_200", "sim_400", "sim_200", "out_and_back", "custom"];
let running = false, elapsedTime = 0, elapsedDistance = 0;
let targetDistance = 2000, speedKmh = 10, timerId = null;
// 多开时两个实例抢 CPU，setInterval 的 tick 会被拖慢；若按 tick 数计时，
// 服务端以为只过了 100 秒、App 那边真实过了 130 秒，距离固定、时间变长 → 配速被拖慢。
// 所以按墙钟推进：dt 取真实毫秒差，距离按 dt 积分。
let runStartMs = 0, lastTickMs = 0, tickCount = 0;
// 默认起点：广东茂名农林科技职业学院 400m 操场（GCJ02）
let startLat = 21.6581736, startLon = 110.8267683;
let currentLat = startLat, currentLon = startLon;
let routeType = "track_400", routeBearing = 45, trackBearing = 90;
let customWaypoints = [];
let realismEnabled = false;
const ROUTE_POINTS = 360;
let route = [], routeTotalDistance = 0;
let customTimeApplied = false;
let shakeTimer = null, shakeBusy = false;
let speedNow = 10;              // 瞬时速度 km/h
let speedBase = 10;             // 补偿后的基准速度（= 用户目标平均速度 / 包络均值）
let speedWander = 0;            // 当前偏离量（相对基准速度的比例）
let speedWanderInit = false;
let speedPhase = [0, 0, 0, 0];  // 四段周期波的随机初相
let speedBurst = null;          // 一次性事件：{until, amp}，冲刺或掉速
let speedPause = [];            // 一次性事件：{startT, endT}，真停下来（系鞋带/喘）

function initSpeedProfile() {
    speedPhase = [Math.random() * 6.283, Math.random() * 6.283,
                  Math.random() * 6.283, Math.random() * 6.283];
    speedWander = 0;
    speedBurst = null;
    // 每次跑安排 1~2 次"真的停住"。必须按【时间】而不是【进度】定义窗口：
    // 按进度定义时，0.2 倍速会把 12 秒的停顿拉成 50 多秒，200m 分段直接崩成 "12'46""。
    // 而且窗口必须互不重叠：叠在一起会变成一个 30 秒的长停顿，分段配速同样崩。
    const totalSec = targetDistance / (speedKmh * 1000 / 3600);
    const n = Math.random() < 0.55 ? 1 : 2;
    const raw = [];
    for (let i = 0; i < n; i++) {
        const st = totalSec * (0.26 + Math.random() * 0.52);
        raw.push({ startT: Math.round(st), endT: Math.round(st + 8 + Math.random() * 9) });
    }
    raw.sort(function (a, b) { return a.startT - b.startT; });
    speedPause = [];
    for (let i = 0; i < raw.length; i++) {
        // 与上一段至少隔 45 秒，避免连成一次长停
        if (i > 0 && raw[i].startT < speedPause[i - 1].endT + 45) continue;
        speedPause.push(raw[i]);
    }
    log("INFO", "本次安排暂停 " + speedPause.map(function (p) {
        return p.startT + "s~" + p.endT + "s";
    }).join(", "));
}

// 均值回归随机游走：注意力漂移、呼吸节奏造成的慢漂移
function stepSpeedWander() {
    const sigma = 0.030;        // 每步扰动强度
    const theta = 0.05;         // 回归系数（越小越慢）
    speedWander += -theta * speedWander + sigma * (Math.random() * 2 - 1);
    if (speedWander > 0.10) speedWander = 0.10;
    if (speedWander < -0.10) speedWander = -0.10;
}

// 多尺度周期起伏：260s / 97s / 43s / 17s 四个尺度叠加。
// 为什么必须有 260s 这种长周期：App 的「配速」是按滚动 1km 窗口算的，
// 20s 以内的抖动会被窗口抹平 —— 上一版最慢 5'52 / 最快 5'47 只差 5 秒，就是这个原因。
// 260s 约等于 2km 跑完时间的 1/3，能拉出「开局飘 → 中段沉 → 后段喘」的整体走势。
function speedWave(t) {
    return 0.115 * Math.sin(2 * Math.PI * t / 260.0 + speedPhase[0])
         + 0.070 * Math.sin(2 * Math.PI * t / 97.0 + speedPhase[1])
         + 0.042 * Math.sin(2 * Math.PI * t / 43.0 + speedPhase[2])
         + 0.020 * Math.sin(2 * Math.PI * t / 17.0 + speedPhase[3]);
}

// 一次性事件：中途猛冲一段，或系鞋带 / 岔气式掉速。平均约每 100 秒触发一次。
function stepSpeedBurst(t) {
    if (speedBurst) {
        if (t < speedBurst.until) return speedBurst.amp;
        speedBurst = null;
    }
    if (Math.random() < 0.010) {
        const up = Math.random() < 0.42;
        speedBurst = {
            until: t + (up ? 14 + Math.random() * 20 : 10 + Math.random() * 18),
            amp: up ? (0.09 + Math.random() * 0.10) : -(0.14 + Math.random() * 0.14)
        };
    }
    return 0;
}

// 起跑爬升 → 中段体力下滑 → 终点冲刺
// 注意：爬坡/冲刺段必须按【绝对距离】限长，不能只按 progress 百分比。
// 400m 时 10% = 40m（十几秒）没问题，但 42.2km 时 10% = 4.2km，
// 开头半小时一直在 55%~107% 之间爬，看起来就像"不移动"。
function speedEnvelope(progress, totalDist) {
    const total = (totalDist > 0 ? totalDist : (typeof targetDistance === "number" ? targetDistance : 2000)) || 1;
    // 起跑加速最多 150m，冲刺最多 250m；短距离仍按原百分比（不放大）
    const rampIn = Math.min(total * 0.10, 150) / total;
    const rampOut = Math.min(total * 0.12, 250) / total;
    let e = 1.0;
    if (progress < rampIn) {
        e *= 0.55 + (progress / rampIn) * 0.52;                                           // 起跑 55% → 107%
    } else if (progress < rampIn + 0.08) {
        e *= 1.07 - ((progress - rampIn) / 0.08) * 0.09;                                  // 回落 107% → 98%
    }
    if (progress > 0.20 && progress < 0.85) {
        e *= 1.0 - ((progress - 0.20) / 0.65) * 0.16;                                     // 体力下滑 16%
    }
    if (progress > 1 - rampOut) {
        e *= 1.0 + ((progress - (1 - rampOut)) / rampOut) * 0.16;                         // 最后冲刺 +16%
    }
    return e;
}

// 真停下来：配速曲线上会留下一段接近 0 的坑，这是"人"最像的证据。
// 0.22（约 2.5km/h）会走成"原地踏步"，App 会把这些点当静止丢弃、距离少算 19%，
// 所以用 0.38（约 4.3km/h，快步走）—— 图形上仍是明显的坑，但点不会被丢。
function pauseFactor(t) {
    if (!Array.isArray(speedPause)) return 1;
    for (let i = 0; i < speedPause.length; i++) {
        const p = speedPause[i];
        if (t >= p.startT && t < p.endT) return 0.38;
    }
    return 1;
}

// 预估整段速度曲线的平均倍率。用户设的 speed 是「平均配速」，
// 而包络（起跑慢/体力下滑）和暂停会把它拉低，必须预先补偿，
// 否则设 11.2 实际跑出 8.58 km/h、配速从 5'21" 变 7'00"。
// 注意：平均速度 = 总距离/总时间，是「按距离加权的调和平均」，
// 用时间平均会高估（起跑慢的那几十秒几乎不产生距离）。所以这里做数值求解：
// 给定 speedBase 正演一遍，看实际平均速度，按比例回修，迭代到收敛。
function estAvgFactor(totalSec) {
    let sum = 0, n = 0;
    for (let t = 0; t < totalSec; t += 1) {
        sum += speedEnvelope(t / totalSec) * pauseFactor(t);
        n++;
    }
    return n > 0 ? Math.max(0.5, sum / n) : 1;
}

function solveSpeedBase(speedKmh, totalDist) {
    let sb = speedKmh;
    const dt = 0.5;
    // 时间上限必须随距离走：原来写死 7200s（2 小时），跑 42.2km 需要 ~4.9 小时，
    // 循环到 7200s 就带着 d < totalDist 退出，下面又用【完整目标距离】算均速，
    // 得出一个虚高的 avg → 每轮把 sb 往下压，8 轮后 sb≈0.004 km/h，页面就成了"不移动"。
    const maxSec = Math.max(7200, (totalDist / (speedKmh * 1000 / 3600)) * 4 + 600);
    for (let iter = 0; iter < 8; iter++) {
        let t = 0, d = 0;
        while (d < totalDist && t < maxSec) {
            const p = Math.min(1, d / totalDist);
            let pf = pauseFactor(t);
            let v = sb * speedEnvelope(p, totalDist) * pf;
            const lo = sb * (pf < 0.5 ? 0.34 : 0.48);
            if (v < lo) v = lo;
            if (v > sb * 1.30) v = sb * 1.30;
            d += v * 1000 / 3600 * dt;
            t += dt;
        }
        // 用实际跑到的 d 算均速；没跑完说明 sb 太小，直接按缺口放大而不是拿 totalDist 硬算
        const avgKmh = t > 0 ? (d / t) * 3.6 : 0;
        if (!(avgKmh > 0.01)) { sb = Math.max(sb, speedKmh); break; }
        if (Math.abs(avgKmh - speedKmh) < 0.01) break;
        const ratio = speedKmh / avgKmh;
        // 单轮最多调整 3 倍，防止一次迭代跳飞
        sb = sb * Math.min(3, Math.max(1 / 3, ratio));
    }
    // 兜底：绝对不允许解出 <=0 的基准速度（负数/零会让整个注入静止）
    if (!(sb > 0.3)) sb = speedKmh;
    if (sb > speedKmh * 3) sb = speedKmh * 3;
    return sb;
}


function generateRoute() {
    switch (routeType) {
        case "out_and_back": return generateOutBackRoute();
        case "track_400": return generateTrackRoute();
        case "track_200": return generateTrackRoute();
        case "sim_400": return generateSimTrackRoute();
        case "sim_200": return generateSimTrackRoute();
        case "custom": return generateCustomRoute();
        default: return generateTrackRoute();
    }
}

function generateOutBackRoute() {
    const halfM = targetDistance / 2, cosLat = Math.cos(startLat * Math.PI / 180);
    const br = routeBearing * Math.PI / 180;
    const mLat = 111320, mLon = 111320 * cosLat;
    const dLat = (halfM / mLat) * Math.cos(br), dLon = (halfM / mLon) * Math.sin(br);
    const steps = ROUTE_POINTS / 2, pts = [];
    for (let i = 0; i <= steps; i++) {
        const r = i / steps;
        pts.push({ lat: startLat + dLat * r, lon: startLon + dLon * r });
    }
    for (let i = steps - 1; i >= 0; i--) {
        const r = i / steps;
        pts.push({ lat: startLat + dLat * r, lon: startLon + dLon * r });
    }
    return pts;
}
// 标准跑道骨架：给定沿线里程，返回局部坐标 + 单位切向量 + 是否处在弯道 + 弯道相位(0..1)
function trackSkeleton(dist, STRAIGHT, RADIUS) {
    const halfS = STRAIGHT / 2, halfC = Math.PI * RADIUS;
    const total = STRAIGHT * 2 + halfC * 2;
    const d = ((dist % total) + total) % total;
    if (d < STRAIGHT) {
        return { dx: -halfS + (d / STRAIGHT) * STRAIGHT, dy: -RADIUS, tx: 1, ty: 0, curve: 0 };
    }
    if (d < STRAIGHT + halfC) {
        const r = (d - STRAIGHT) / halfC, a = -Math.PI / 2 + r * Math.PI;
        return { dx: halfS + RADIUS * Math.cos(a), dy: RADIUS * Math.sin(a), tx: -Math.sin(a), ty: Math.cos(a), curve: r };
    }
    if (d < STRAIGHT * 2 + halfC) {
        const r = (d - STRAIGHT - halfC) / STRAIGHT;
        return { dx: halfS - r * STRAIGHT, dy: RADIUS, tx: -1, ty: 0, curve: 0 };
    }
    const r = (d - STRAIGHT * 2 - halfC) / halfC, a = Math.PI / 2 + r * Math.PI;
    return { dx: -halfS + RADIUS * Math.cos(a), dy: RADIUS * Math.sin(a), tx: -Math.sin(a), ty: Math.cos(a), curve: r };
}

// 真人化：把标准跑道扭成"一个大学生的手机 GPS 轨迹"
// 五层叠加 —— 起跑挤内道 · 慢速换道 · 切弯内收 · 步级晃动 · 手机定位噪声
function makeHumanizer(totalLen) {
    const laneBase = 0.8 + Math.random() * 2.6;           // 起手站第 2~4 道
    const driftAmp = 1.1 + Math.random() * 1.4;           // 换道漂移幅度(m)
    const driftPer = totalLen * (0.55 + Math.random() * 1.4);
    const driftPh = Math.random() * Math.PI * 2;
    const cutAmp = 0.9 + Math.random() * 1.6;             // 切弯内收(m)
    const wobAmp = 0.34 + Math.random() * 0.26;           // 步级晃动(m)，手机 GPS 在操场上就是这个量级
    const wobPh = Math.random() * Math.PI * 2;
    const seed = Math.random() * Math.PI * 2;
    const laneWhoosh = Math.random() * 10 + 8;            // 前 N 米从外道往内道挤
    const noiseAmp = 0.55 + Math.random() * 0.5;          // 定位噪声(m)
    const noisePh = Math.random() * Math.PI * 2;
    // 不规则节奏：跑者步频会漂，用一个缓慢变化的谐波组
    function wobble(d) {
        const t = d / 1.15;                              // 约 1.15m 一个"步"
        return wobAmp * (Math.sin(t + wobPh)
            + 0.68 * Math.sin(t * 1.63 + seed * 1.7)
            + 0.41 * Math.sin(t * 2.41 + seed * 2.9)
            + 0.22 * Math.sin(t * 0.53 + seed * 0.7));
    }
    // 手机 GPS 的低频漂移：操场边上的楼、树冠、看台都会把解算结果拽一下
    function gnss(d) {
        return noiseAmp * (Math.sin(d / 37 + noisePh) + 0.55 * Math.sin(d / 13.3 + noisePh * 2.1));
    }
    return function lateral(d, sk) {
        let off = laneBase;
        if (d < laneWhoosh) off += (1 - d / laneWhoosh) * (1.6 + driftAmp * 0.7);   // 起跑挤进来
        off += driftAmp * Math.sin((2 * Math.PI * d) / driftPer + driftPh);          // 慢速换道
        if (sk.curve > 0) off -= cutAmp * Math.sin(sk.curve * Math.PI) ** 2;         // 切弯
        off += wobble(d) + gnss(d);
        return off;
    };
}

function generateTrackRoute() {
    // 400m: straights 84.39m, radius 36.5m; 200m: half scale
    const is200 = routeType === "track_200";
    const STRAIGHT = is200 ? 42.195 : 84.39, RADIUS = is200 ? 18.25 : 36.5;
    const cosLat = Math.cos(startLat * Math.PI / 180);
    const mLat = 111320, mLon = 111320 * cosLat;
    const totalLen = STRAIGHT * 2 + Math.PI * RADIUS * 2;
    const br = trackBearing * Math.PI / 180;
    const cosB = Math.cos(br), sinB = Math.sin(br);
    function rot(dx, dy) { return { x: dx * cosB - dy * sinB, y: dx * sinB + dy * cosB }; }

    // 采样密度按弧长走（0.6m 一个点），弯道/晃动都不会被抽稀
    const N = Math.max(ROUTE_POINTS, Math.round(totalLen / 0.6));
    const human = makeHumanizer(totalLen);
    const pts = [];
    for (let i = 0; i <= N; i++) {
        const dist = (i / N) * totalLen;
        const sk = trackSkeleton(dist, STRAIGHT, RADIUS);
        // 外法向 = 切向量顺时针转 90°（ty, -tx）
        const off = human(dist, sk);
        const dx = sk.dx + sk.ty * off;
        const dy = sk.dy - sk.tx * off;
        const rxy = rot(dx, dy);
        pts.push({ lat: startLat + rxy.y / mLat, lon: startLon + rxy.x / mLon });
    }
    return pts;
}

function generateSimTrackRoute() {
    const is200 = routeType === "sim_200";
    const targetMeters = is200 ? 200 : 400;
    const N = ROUTE_POINTS;
    const baseR = targetMeters / (2 * Math.PI);
    const AXIS_X = 1.22, AXIS_Y = 0.82;
    const br = trackBearing * Math.PI / 180;
    const cosB = Math.cos(br), sinB = Math.sin(br);

    const raw = [];
    for (let i = 0; i < N; i++) {
        const a = (2 * Math.PI * i) / N;
        const wave = 1
            + 0.055 * Math.sin(3 * a + 0.7)
            + 0.035 * Math.sin(7 * a + 1.9)
            + 0.020 * Math.sin(11 * a + 0.3);
        const x = baseR * AXIS_X * Math.cos(a) * wave;
        const y = baseR * AXIS_Y * Math.sin(a) * wave;
        raw.push({ x, y });
    }

    let rawLen = 0;
    for (let i = 0; i < N; i++) {
        const j = (i + 1) % N;
        const dx = raw[j].x - raw[i].x, dy = raw[j].y - raw[i].y;
        rawLen += Math.sqrt(dx * dx + dy * dy);
    }
    const scale = targetMeters / rawLen;

    const cosLat = Math.cos(startLat * Math.PI / 180);
    const mLat = 111320, mLon = 111320 * cosLat;
    const pts = [];
    for (let i = 0; i < N; i++) {
        const x = raw[i].x * scale, y = raw[i].y * scale;
        const rx = x * cosB - y * sinB;
        const ry = x * sinB + y * cosB;
        pts.push({ lat: startLat + ry / mLat, lon: startLon + rx / mLon });
    }
    pts.push({ lat: pts[0].lat, lon: pts[0].lon });
    return pts;
}

function generateCustomRoute() {
    if (customWaypoints.length < 2) return generateTrackRoute();
    const pts = [];
    for (let w = 0; w < customWaypoints.length - 1; w++) {
        const f = customWaypoints[w], t = customWaypoints[w + 1];
        const segD = haversine(f.lat, f.lon, t.lat, t.lon);
        const n = Math.max(2, Math.round(segD / 5));
        for (let i = 0; i < n; i++) {
            const r = i / (n - 1);
            pts.push({ lat: f.lat + (t.lat - f.lat) * r, lon: f.lon + (t.lon - f.lon) * r });
        }
    }
    return pts;
}

function haversine(lat1, lon1, lat2, lon2) {
    const R = 6371000;
    const dLat = (lat2 - lat1) * Math.PI / 180;
    const dLon = (lon2 - lon1) * Math.PI / 180;
    const a = Math.sin(dLat / 2) ** 2 + Math.cos(lat1 * Math.PI / 180) * Math.cos(lat2 * Math.PI / 180) * Math.sin(dLon / 2) ** 2;
    return R * 2 * Math.atan2(Math.sqrt(a), Math.sqrt(1 - a));
}

function calcRouteLength(pts) {
    let t = 0;
    for (let i = 0; i < pts.length - 1; i++) t += haversine(pts[i].lat, pts[i].lon, pts[i + 1].lat, pts[i + 1].lon);
    return t;
}

function calcRouteTotalDistance() {
    return calcRouteLength(route);
}

// 只生成预览用的路线：临时借用全局参数，算完立刻还原，不影响正在跑的这次
function buildRoute(cfg) {
    const saved = {
        routeType, routeBearing, trackBearing,
        customWaypoints, startLat, startLon, targetDistance
    };
    try {
        const p = cfg || {};
        if (p.routeType) routeType = String(p.routeType);
        if (isFinite(Number(p.routeBearing))) routeBearing = Number(p.routeBearing);
        if (isFinite(Number(p.trackBearing))) trackBearing = Number(p.trackBearing);
        if (isFinite(Number(p.lat))) startLat = Number(p.lat);
        if (isFinite(Number(p.lon))) startLon = Number(p.lon);
        if (isFinite(Number(p.distance)) && Number(p.distance) > 0) targetDistance = Number(p.distance);
        if (Array.isArray(p.customWaypoints)) {
            customWaypoints = p.customWaypoints
                .map(function (w) {
                    if (!w) return null;
                    const la = Number(w.lat !== undefined ? w.lat : w[0]);
                    const lo = Number(w.lon !== undefined ? w.lon : w[1]);
                    return isFinite(la) && isFinite(lo) ? { lat: la, lon: lo } : null;
                })
                .filter(Boolean);
        }
        const pts = generateRoute();
        return { points: pts, totalDistance: calcRouteLength(pts) };
    } finally {
        routeType = saved.routeType; routeBearing = saved.routeBearing;
        trackBearing = saved.trackBearing;
        customWaypoints = saved.customWaypoints;
        startLat = saved.startLat; startLon = saved.startLon;
        targetDistance = saved.targetDistance;
    }
}

function getRoutePointWithHeading(distance) {
    if (route.length < 2) return { lat: currentLat, lon: currentLon, heading: 0 };
    const loops = routeType === "custom" ? false : true;
    const d = loops ? (distance % routeTotalDistance) : Math.min(distance, routeTotalDistance);
    let acc = 0;
    for (let i = 0; i < route.length - 1; i++) {
        const seg = haversine(route[i].lat, route[i].lon, route[i + 1].lat, route[i + 1].lon);
        if (acc + seg >= d || i === route.length - 2) {
            const r = seg > 0 ? (d - acc) / seg : 0;
            const lat = route[i].lat + r * (route[i + 1].lat - route[i].lat);
            const lon = route[i].lon + r * (route[i + 1].lon - route[i].lon);
            const cosLat = Math.cos(lat * Math.PI / 180);
            const north = (route[i + 1].lat - route[i].lat) * 111320;
            const east = (route[i + 1].lon - route[i].lon) * 111320 * cosLat;
            const len = Math.sqrt(north * north + east * east);
            const heading = len > 0 ? Math.atan2(east / len, north / len) : 0;
            return { lat: lat, lon: lon, heading: heading };
        }
        acc += seg;
    }
    return { lat: route[route.length - 1].lat, lon: route[route.length - 1].lon, heading: 0 };
}

function offsetByMeters(lat, lon, heading, meters) {
    const cosLat = Math.cos(lat * Math.PI / 180);
    const fN = Math.cos(heading), fE = Math.sin(heading);
    const dN = -meters * fE;
    const dE = meters * fN;
    return { lat: lat + dN / 111320, lon: lon + dE / (111320 * cosLat) };
}

function isRealismRoute() {
    return routeType === "track_400" || routeType === "track_200" || routeType === "sim_400" || routeType === "sim_200";
}

function realismLateralOffset(distance) {
    const lap = routeTotalDistance > 0 ? distance / routeTotalDistance : 0;
    const within = distance % routeTotalDistance;
    const lapDrift = 3.2 * Math.sin(lap * 2.39996323 + 0.7) + 1.6 * Math.sin(lap * 0.8317 + 2.1);
    const breathing = 1.1 * Math.sin((within / routeTotalDistance) * Math.PI * 4 + lap * 1.7);
    const entryLen = Math.min(routeTotalDistance * 0.5, 220);
    const entry = distance < entryLen ? 5 * (1 - distance / entryLen) : 0;
    return lapDrift + breathing + entry;
}

function getPositionOnRoute(distance) {
    const base = getRoutePointWithHeading(distance);
    if (!realismEnabled || !isRealismRoute()) return { lat: base.lat, lon: base.lon };
    const offset = realismLateralOffset(distance);
    return offsetByMeters(base.lat, base.lon, base.heading, offset);
}

function addJitter(lat, lon) {
    return { lat: lat + (Math.random() - 0.5) * 0.00001, lon: lon + (Math.random() - 0.5) * 0.00001 };
}

function startRunning() {
    if (running) return { success: false, error: "已经在跑了，请先停止" };
    if (!connected) {
        log("ERROR", "请先连接模拟器");
        broadcast({ type: "error", message: "请先连接模拟器" });
        return { success: false, error: "请先连接模拟器" };
    }
    running = true; elapsedTime = 0; elapsedDistance = 0;
    targetDistance = simState.targetDistance; speedKmh = simState.speed;
    startLat = simState.startLat; startLon = simState.startLon;
    currentLat = startLat; currentLon = startLon;
    routeType = simState.routeType || "track_400";
    if (ROUTE_TYPES.indexOf(routeType) < 0) routeType = "track_400";
    routeBearing = simState.routeBearing || 45;
    trackBearing = simState.trackBearing || 0;
    customWaypoints = simState.customWaypoints || [];
    realismEnabled = !!simState.realismEnabled;

    // 参数兜底：速度 0 会让跑步卡死，距离 0 会立刻结束
    speedKmh = Math.min(30, Math.max(1, Number(speedKmh) || 10));
    targetDistance = Math.min(100000, Math.max(100, Number(targetDistance) || 2000));
    simState.speed = speedKmh;
    simState.targetDistance = targetDistance;

    speedNow = speedKmh; speedWander = 0; speedWanderInit = true;
    initSpeedProfile();
    // 包络与暂停会压低平均值，这里数值反解基准速度，保证 App 侧平均配速 ≈ --speed 对应的配速
    speedBase = solveSpeedBase(speedKmh, targetDistance);
    runStartMs = Date.now(); lastTickMs = runStartMs; tickCount = 0;
    log("INFO", "速度补偿: 目标 " + speedKmh + " km/h → 基准 " + speedBase.toFixed(2) + " km/h"
        + "（含起跑爬坡/体力下滑/冲刺/暂停）");
    route = generateRoute();
    routeTotalDistance = calcRouteTotalDistance();
    if (!route || route.length < 2 || !(routeTotalDistance > 0)) {
        log("WARN", "路线长度异常（自定义点太少？），已回退为 400 米标准跑道");
        routeType = "track_400";
        simState.routeType = "track_400";
        route = generateTrackRoute();
        routeTotalDistance = calcRouteTotalDistance();
    }
    log("INFO", "路线: " + routeType + ", 总长: " + (routeTotalDistance / 1000).toFixed(2) + "km");
    const startPos = getPositionOnRoute(0);
    // 起跑前先把 provider 建好 + 灌一次起点：
    // 否则 App 记下的第一个点还是模拟器出厂坐标，整条轨迹画到别处、距离恒 0。
    // 注意：这里不能同步阻塞（会卡死事件循环、连带 SSE 和一条龙都挂），改为先跑起来再补灌。
    var wgs = gcj02ToWgs84(startPos.lat, startPos.lon);
    var primeLat = wgs.lat + CALIB_LAT, primeLon = wgs.lon + CALIB_LON;
    gpsPrimed = true;
    log("INFO", "起点已灌入 mock: " + primeLat.toFixed(7) + "," + primeLon.toFixed(7));
    ensureTestProviders()
        .then(function () { return pushMockLocation(primeLat, primeLon); })
        .then(function () { log("INFO", "test provider 就绪，起点已确认"); })
        .catch(function (e) { log("WARN", "test provider 初始化失败: " + (e && e.message || e)); });
    log("INFO", "开始跑步 - 目标: " + (targetDistance / 1000).toFixed(1) + "km, 速度: " + speedKmh + "km/h");

    timerId = setInterval(function() {
        if (!running) return;
        // 墙钟推进：多开抢 CPU 时 setInterval 会被拖到 1.3~1.6 秒一次，
        // 按 tick 数计时会让 App 侧时间变长、配速变慢。这里用真实 dt 积分。
        const now = Date.now();
        let dt = (now - lastTickMs) / 1000;
        if (!(dt > 0)) dt = 1;
        if (dt > 5) dt = 5;                       // 卡顿兜底，避免一次补太多
        lastTickMs = now;
        elapsedTime = Math.round((now - runStartMs) / 1000);
        tickCount++;
        // 真实感速度：基准 × 起终点包络 × (1 + 慢漂移 + 多尺度起伏 + 一次性事件)
        const prog = Math.min(1, elapsedDistance / targetDistance);
        stepSpeedWander();
        const burst = stepSpeedBurst(elapsedTime);
        const pause = pauseFactor(elapsedTime);
        const factor = (1 + speedWander + speedWave(elapsedTime) + burst) * pause;
        speedNow = speedBase * speedEnvelope(prog, targetDistance) * factor;
        if (speedNow < speedBase * (pause < 0.5 ? 0.34 : 0.48)) speedNow = speedBase * (pause < 0.5 ? 0.34 : 0.48);
        if (speedNow > speedBase * 1.30) speedNow = speedBase * 1.30;   // 上限，超过 App 会判作弊
        const speedMs = (speedNow * 1000) / 3600;
        elapsedDistance += speedMs * dt;
        if (elapsedDistance >= targetDistance) {
            elapsedDistance = targetDistance;
            stopRunning();
            log("INFO", "跑步完成！");
            broadcast(Object.assign({ type: "finished" }, runSummary()));
            return;
        }
        const pos = getPositionOnRoute(elapsedDistance);
        const j = addJitter(pos.lat, pos.lon);
        currentLat = j.lat; currentLon = j.lon;
        var wgs = gcj02ToWgs84(currentLat, currentLon); injectGPS(wgs.lat + CALIB_LAT, wgs.lon + CALIB_LON);
        broadcast(Object.assign({ type: "update" }, runSummary(), {
            elapsedDistance: Math.round(elapsedDistance * 10) / 10
        }));
        if (tickCount % 5 === 0) log("GPS", "位置: " + currentLat.toFixed(7) + ", " + currentLon.toFixed(7) + " | 距离: " + (elapsedDistance / 1000).toFixed(2) + "km");
    }, UPDATE_INTERVAL);
    saveSettings();
    broadcast({ type: "started" });
    if (simState.shakeEnabled) startShake(parseInt(simState.cadence) || 0);
    return { success: true };
}

// 统一的运行状态快照：SSE 首帧、/api/status、停止事件都用它，避免各接口字段不一致
function runSummary() {
    return {
        vm: VM_INDEX, instanceTag: INSTANCE_TAG, port: PORT, adbSerial: ADB_SERIAL,
        connected: connected, running: running,
        device: deviceName, platform: devicePlatform,
        elapsedTime: elapsedTime, elapsedDistance: elapsedDistance,
        currentLat: currentLat, currentLon: currentLon,
        speed: speedKmh, targetDistance: targetDistance,
        currentSpeed: Math.round(speedNow * 100) / 100,
        routeType: routeType, routeTotalDistance: routeTotalDistance,
        progress: targetDistance > 0 ? Math.min(100, Math.round(elapsedDistance / targetDistance * 100)) : 0,
        customTimeApplied: customTimeApplied,
        runner: runnerSummary()
    };
}

function stopRunning() {
    const wasRunning = running;
    running = false;
    if (timerId) { clearInterval(timerId); timerId = null; }
    stopShake();
    if (wasRunning) {
        broadcast(Object.assign({ type: "stopped" }, runSummary()));
        log("INFO", "已停止 · 距离 " + (elapsedDistance / 1000).toFixed(2) + " km / 用时 " +
            Math.floor(elapsedTime / 60) + " 分 " + (elapsedTime % 60) + " 秒");
    } else {
        broadcast(Object.assign({ type: "state" }, runSummary()));
    }
    if (customTimeApplied) {
        var tr = restoreSystemTime();
        if (tr && tr.success) log("INFO", "跑步结束，已自动恢复真实时间");
    }
}

function triggerShake() {
    if (shakeBusy) return;
    shakeBusy = true;
    exec('"' + MUMU_CLI + '" control --vmindex ' + VM_INDEX + ' tool func --name shake', { timeout: 5000 }, function(err) {
        shakeBusy = false;
        if (err) log("ERROR", "晃动计步触发失败: " + err.message);
    });
}
function startShake(cadence) {
    stopShake();
    if (!cadence || cadence <= 0) return;
    var ms = Math.max(180, Math.round(60000 / cadence));
    shakeTimer = setInterval(triggerShake, ms);
    log("INFO", "实验性晃动计步已开启: " + cadence + " 步/分钟");
}
function stopShake() {
    if (shakeTimer) { clearInterval(shakeTimer); shakeTimer = null; }
    shakeBusy = false;
}

function resetSim() {
    stopRunning();
    elapsedTime = 0; elapsedDistance = 0;
    runStartMs = 0; lastTickMs = 0; tickCount = 0;
    currentLat = startLat; currentLon = startLon;
    broadcast({ type: "reset" });
}

// ============ 一条龙（run_mm.py）============
// WebUI 的「一条龙」按钮：不起 python 交互，直接 spawn run_mm.py，把 stdout 收进环形缓冲，
// 前端用 /api/runner/log?since=N 增量拉。跑完解析详情页那行，回填给前端做质控。
const RUN_LOG_MAX = 800;
let runnerProc = null, runnerLog = [], runnerSeq = 0;
let runnerTag = null, runnerStartMs = 0, runnerRc = null, runnerStage = "", runnerDetail = null, runnerCmd = null;
// 手动停止时 taskkill /F 会让子进程以 exit code 1 退出，光看 code 会误报「异常退出(1)」。
// 用一个标志区分「我主动杀的」和「它自己崩的」。
let runnerStopping = false;

function runnerPush(line) {
    runnerLog.push({ n: ++runnerSeq, t: Date.now(), s: line });
    if (runnerLog.length > RUN_LOG_MAX) runnerLog.splice(0, runnerLog.length - RUN_LOG_MAX);
    broadcast({ type: "runner", line: line, n: runnerSeq });
    // 详情页那行：含「公里」「|」「配速」的就是质控结果
    if (line.indexOf("公里") >= 0 && line.indexOf("|") >= 0 && line.indexOf("配速") >= 0) {
        runnerDetail = line.replace(/^\s*\[\d{2}:\d{2}:\d{2}\]\s*/, "").replace(/^\s+/, "").trim();
    }
    // 阶段行：run_mm.py 打的是 "[16:07:18] === 等跑完 ==="，前面有时间戳，不能锚 ^
    const m = line.match(/===\s*(.+?)\s*===/);
    if (m) {
        runnerStage = m[1];
        broadcast(Object.assign({ type: "runnerStage", stage: runnerStage }, runnerSummary()));
    }
}

function runnerSummary() {
    return {
        active: !!runnerProc,
        tag: runnerTag,
        stage: runnerStage,
        rc: runnerRc,
        elapsed: runnerStartMs ? Math.round((Date.now() - runnerStartMs) / 1000) : 0,
        detail: runnerDetail,
        seq: runnerSeq,
        cmd: runnerCmd
    };
}

function startRunner(opts) {
    if (runnerProc) return { success: false, error: "一条龙正在运行中，先停下" };
    if (running) return { success: false, error: "轨迹注入正在跑，先停止再开一条龙" };
    if (!connected) return { success: false, error: "模拟器未连接" };
    const o = opts || {};
    const dist = Math.max(100, Number(o.distance || simState.targetDistance) || 2000);
    const speed = Math.max(1, Number(o.speed || simState.speed) || 11);
    const ratio = Number(o.ratio) > 0 ? Number(o.ratio) : 0.907;
    const stride = Number(o.stride) >= 0 ? Number(o.stride) : 0;
    const amp = Number(o.amp) >= 0 ? Number(o.amp) : 0.35;
    const tag = String(o.tag || ("W" + VM_INDEX + "_" + Date.now().toString().slice(-5))).replace(/[^\w\-]/g, "");
    const args = [RUNNER, "--vm", String(VM_INDEX), "--dist", String(Math.round(dist)),
        "--speed", String(speed), "--ratio", String(ratio),
        "--stride", String(stride), "--amp", String(amp), "--tag", tag];
    runnerLog = []; runnerSeq = 0; runnerDetail = null; runnerRc = null;
    runnerTag = tag; runnerStage = "启动"; runnerStartMs = Date.now(); runnerCmd = args.join(" ");
    log("INFO", "一条龙启动: " + runnerCmd);
    let p;
    try {
        p = spawn(PYTHON, args, {
            cwd: path.dirname(RUNNER),
            env: Object.assign({}, process.env, { PYTHONIOENCODING: "utf-8" }),
            windowsHide: true
        });
    } catch (e) {
        runnerProc = null; runnerStage = "";
        return { success: false, error: "拉起 run_mm.py 失败: " + (e && e.message || e) };
    }
    runnerProc = p;
    const pump = function (buf) {
        String(buf || "").split(/\r?\n/).forEach(function (l) { if (l.trim()) runnerPush(l); });
    };
    if (p.stdout) p.stdout.on("data", pump);
    if (p.stderr) p.stderr.on("data", pump);
    p.on("error", function (e) {
        runnerPush("[启动错误] " + (e && e.message || e));
    });
    p.on("close", function (code, signal) {
        runnerRc = code;
        runnerProc = null;
        if (runnerStopping) {
            // 我们自己 taskkill 的，code 会是 1 或 null，不算异常
            runnerStage = "已停止";
            runnerStopping = false;
        } else if (code === 0) {
            runnerStage = "完成";
        } else if (code === null || signal) {
            // 被外部 taskkill / 父进程退出带走的场景，Node 给的是 null
            runnerStage = "已停止";
        } else {
            runnerStage = "异常退出(" + code + ")";
        }
        runnerPush("=== " + runnerStage + " ===");
        log(runnerStage === "异常退出(" + code + ")" ? "WARN" : "INFO",
            "一条龙结束 rc=" + code + (signal ? " sig=" + signal : "") + (runnerDetail ? " · " + runnerDetail : ""));
        broadcast(Object.assign({ type: "runnerDone", rc: code, detail: runnerDetail }, runSummary()));
    });
    broadcast(Object.assign({ type: "runnerStart", tag: tag }, runSummary()));
    return { success: true, tag: tag, cmd: runnerCmd };
}

function stopRunner() {
    if (!runnerProc) return { success: false, error: "没有在跑的一条龙" };
    const p = runnerProc;
    runnerStage = "已手动停止";
    runnerStopping = true;
    try {
        // 顺序很重要：先 taskkill /T 把整棵进程树杀掉（run_mm.py + 它 spawn 的 steps_direct.py），
        // 以前是先 p.kill() 再 taskkill，父进程一死 /T 就找不到树，frida 子进程会残留下来
        // 继续往 App 里写步数，还占着 frida 端口。
        if (process.platform === "win32") {
            try { execSync("taskkill /PID " + p.pid + " /T /F", { stdio: "ignore" }); } catch (e) {}
        }
        p.kill();
    } catch (e) {}
    // run_mm.py 被强杀时来不及调 /api/stop，坐标注入会继续在跑（仪表盘看着像"没停"），
    // 这里补一刀。App 那边的会话仍然停在跑步页，用 run_mm 的 clear_stale_session 处理。
    if (running) {
        try { stopRunning(); } catch (e2) {}
    }
    return { success: true };
}

// ============ 兄弟实例登记 ============
// 每个实例一个 server.js 进程，彼此不共享内存。这里用 HTTP 主动探测 3000..3000+MAX_VM-1，
// 只认 /api/status 里带 vm 字段的（老版本 server 没这个字段，会自然被过滤掉）。
function probeInstance(port) {
    return new Promise(function (resolve) {
        const req = http.get({
            host: "127.0.0.1", port: port, path: "/api/status", timeout: 1200,
            headers: { "X-Campus-Token": API_TOKEN }
        }, function (res) {
            let b = "";
            res.setEncoding("utf8");
            res.on("data", function (c) { b += c; });
            res.on("end", function () {
                try {
                    const s = JSON.parse(b);
                    if (typeof s.vm !== "number") return resolve(null);
                    resolve({
                        port: port, vm: s.vm, tag: s.instanceTag,
                        connected: !!s.connected, running: !!s.running,
                        device: s.device, platform: s.platform,
                        progress: s.progress, elapsedDistance: s.elapsedDistance,
                        elapsedTime: s.elapsedTime, speed: s.speed,
                        targetDistance: s.targetDistance, routeType: s.routeType,
                        currentSpeed: s.currentSpeed,
                        runner: s.runner || null
                    });
                } catch (e) { resolve(null); }
            });
        });
        req.on("timeout", function () { req.destroy(); resolve(null); });
        req.on("error", function () { resolve(null); });
    });
}

function listInstances() {
    const ports = [];
    for (let i = 0; i < MAX_VM; i++) ports.push(3000 + i);
    return Promise.all(ports.map(probeInstance)).then(function (rows) {
        return rows.filter(Boolean).sort(function (a, b) { return a.vm - b.vm; });
    });
}

// ============ 清本地数据（切账号用）============
// 华为运动健康的月/年汇总来自设备级本地加密库（aggregateSportStatData 不带账号过滤），
// 只删 mmkv 卡片缓存没用；唯一干净的做法是 force-stop 后 pm clear，再重新登录目标账号。
// 只作用于本实例的 ADB_SERIAL，不碰兄弟实例。
function wipeLocalData() {
    return new Promise(function (resolve) {
        var steps = [];
        var push = function (name, out) {
            var s = { step: name, out: String(out == null ? "" : out).trim().slice(0, 400) };
            steps.push(s);
            log("INFO", "[wipe] " + name + (s.out ? " -> " + s.out.split("\n")[0].slice(0, 120) : ""));
            return s;
        };
        (async function () {
            try {
                if (runnerProc) { stopRunner(); steps.push({ step: "停止一条龙", out: "ok" }); await sleep(1500); }
                if (running) { stopRunning(); steps.push({ step: "停止坐标注入", out: "ok" }); }
                await ensureAdbRoot();
                push("强制停止应用", await sh("am force-stop " + CODON_PKG, 8000));
                await sleep(1200);
                var clr = await sh("pm clear " + CODON_PKG, 20000);
                push("清空应用数据", clr);
                if (!/Success/i.test(clr)) {
                    resolve({ success: false, error: "pm clear 未成功: " + clr.slice(0, 200), steps: steps });
                    return;
                }
                await sleep(1000);
                // pm clear 会把 appops 恢复成默认 deny，必须重新放行，否则起跑后坐标不动
                await allowMockLocation();
                push("恢复 mock_location", await sh("appops get " + CODON_PKG + " android:mock_location", 6000));
                push("重新拉起应用", await sh("am start -n " + CODON_PKG + "/.MainActivity", 12000));
                await sleep(1500);
                var act = await sh("dumpsys activity activities | grep -m1 topResumedActivity", 8000);
                push("前台确认", act);
                log("INFO", "[wipe] 本地数据已清空，请在模拟器里登录目标账号");
                resolve({ success: true, steps: steps, hint: "本地数据已清空。请在模拟器里登录要跑的账号，等同步约 30 秒再开始。" });
            } catch (e) {
                resolve({ success: false, error: String(e && e.message || e), steps: steps });
            }
        })();
    });
}

// ============ 账号快照（免验证码切号） ============
// pm clear 之后每次登录都要短信验证码；而 App 的登录态（token/uid/本地库）全在
//   /data/data/com.huawei.health 这一个目录里（约 400 MB，tar 打包不到 2 秒）。
// 所以：登录过一次就 tar 一份快照放着；以后切号 = 解包那份快照，登录态原样回来，
// 不触发登录流程，也就不需要验证码。快照只落在本实例（ADB_SERIAL）的 /data/local/tmp，
// 不碰兄弟实例。
var ACCT_TMP = "/data/local/tmp";
// tag 直接进 shell 命令行，字符集收窄到字母数字下划线短横线中文，杜绝任何 shell 元字符
var ACCT_TAG_RE = /^[A-Za-z0-9_\-\u4e00-\u9fa5]{1,16}$/;

function acctSnapPath(tag) {
    return ACCT_TMP + "/acct_" + tag + ".tar";
}

async function acctUidOf(tag, fromDevice) {
    // 从 tar 里单独解出 login_data.xml 读 uid（只解一个成员，不展开整个包）
    var xml;
    if (fromDevice) {
        xml = await sh("cd /data/data/com.huawei.health && cat shared_prefs/login_data.xml 2>/dev/null", 6000);
    } else {
        xml = await sh("cd " + ACCT_TMP + " && rm -rf _peek && mkdir -p _peek && " +
            "tar -xf acct_" + tag + ".tar -C _peek com.huawei.health/shared_prefs/login_data.xml 2>/dev/null; " +
            "cat _peek/com.huawei.health/shared_prefs/login_data.xml 2>/dev/null; rm -rf _peek", 20000);
    }
    var m = /old_user_id[^>]*>(\d+)/.exec(xml || "");
    return m ? m[1] : "";
}

async function acctList() {
    var out = await sh("ls -l " + ACCT_TMP + "/acct_*.tar 2>/dev/null", 8000);
    var rows = [];
    String(out || "").split("\n").forEach(function (line) {
        var m = /\s(\d+)\s+(\d{4}-\d{2}-\d{2})\s+(\d{2}:\d{2})\s+\S*\/acct_(.+)\.tar$/.exec(line.trim());
        if (!m) return;
        rows.push({ tag: m[4], size: Number(m[1]), time: m[2] + " " + m[3], uid: "" });
    });
    for (var i = 0; i < rows.length; i++) rows[i].uid = await acctUidOf(rows[i].tag, false);
    var cur = await acctUidOf("", true);
    return { success: true, current: cur, snaps: rows };
}

async function acctSave(tag) {
    if (!ACCT_TAG_RE.test(String(tag || ""))) return { success: false, error: "tag 只能字母数字下划线短横线，最长 32" };
    var steps = [];
    var push = function (n, o) { var s = { step: n, out: String(o == null ? "" : o).trim().slice(0, 300) }; steps.push(s); return s; };
    try {
        await ensureAdbRoot();
        push("强制停止应用", await sh("am force-stop " + CODON_PKG, 8000));
        await sleep(1500);
        var t0 = Date.now();
        var tarOut = await sh("cd /data/data && tar -cf " + acctSnapPath(tag) + " " + CODON_PKG, 180000);
        push("打包", (tarOut || "").trim() || "ok");
        var szOut = await sh("stat -c %s " + acctSnapPath(tag), 8000);
        var sz = parseInt(String(szOut || "0").trim(), 10) || 0;
        if (!sz) { await sh("am start -n " + CODON_PKG + "/.MainActivity", 10000); return { success: false, error: "打包失败", steps: steps }; }
        push("快照大小", (sz / 1048576).toFixed(1) + " MB / " + ((Date.now() - t0) / 1000).toFixed(1) + "s");
        var uid = await acctUidOf(tag, false);
        push("账号 uid", uid || "(读不到)");
        await sh("am start -n " + CODON_PKG + "/.MainActivity", 10000);
        log("INFO", "[acct] 已保存快照 " + tag + "（账号 " + (uid || "?") + "，" + (sz / 1048576).toFixed(1) + " MB）");
        return { success: true, tag: tag, uid: uid, size: sz, steps: steps };
    } catch (e) {
        return { success: false, error: String(e && e.message || e), steps: steps };
    }
}

async function acctRestore(tag) {
    if (!ACCT_TAG_RE.test(String(tag || ""))) return { success: false, error: "tag 非法" };
    var steps = [];
    var push = function (n, o) { var s = { step: n, out: String(o == null ? "" : o).trim().slice(0, 300) }; steps.push(s); return s; };
    try {
        if (runnerProc) { stopRunner(); push("停止一条龙", "ok"); await sleep(1200); }
        if (running) { stopRunning(); push("停止坐标注入", "ok"); }
        await ensureAdbRoot();
        var exists = await sh("ls " + acctSnapPath(tag) + " 2>/dev/null", 6000);
        if (!/acct_/.test(exists || "")) return { success: false, error: "设备上没有快照 " + tag };
        var uid = await acctUidOf(tag, false);
        push("目标账号", uid || "?");
        push("强制停止应用", await sh("am force-stop " + CODON_PKG, 8000));
        await sleep(1500);
        await sh("rm -rf /data/data/" + CODON_PKG, 60000);
        push("清空当前目录", "ok");
        var t0 = Date.now();
        push("解包", (await sh("cd /data/data && tar -xf " + acctSnapPath(tag), 180000) || "").trim() || "ok");
        // 快照里的 db 口令（files/mmkv/preference_save_module，88 字符密文）与加密库是
        // 旧 keystore key 加密的；keystore 的 key 在 pm clear/重建后会换一把，恢复后
        // KeyStoreUtils.d 解不开这段密文（BadPaddingException），健康库打不开 → 跑步
        // 不落库、历史页空。这里清掉旧 PSM 与主健康库，让 App 用当前 key 当场重建，
        // 旧记录随后由云端同步回填（实测 03:07 那轮 1km 可正常落库并出现在历史页）。
        await sh("rm -f /data/data/" + CODON_PKG + "/files/mmkv/preference_save_module " +
            "/data/data/" + CODON_PKG + "/files/mmkv/preference_save_module.crc " +
            "/data/data/" + CODON_PKG + "/databases/hihealth_003.db*", 8000);
        push("清理旧库口令", "已删 PSM 与 hihealth_003.db，等 App 重建");
        await sh("restorecon -R /data/data/" + CODON_PKG, 60000);
        push("耗时", ((Date.now() - t0) / 1000).toFixed(1) + "s");
        // 运行时权限不在 /data/data 里，pm clear 过的那次会丢，恢复后补授一次，
        // 否则一进首页就弹「要允许发送通知吗」，卡住自动化
        await sh("pm grant " + CODON_PKG + " android.permission.POST_NOTIFICATIONS", 8000);
        await sh("pm grant " + CODON_PKG + " android.permission.ACCESS_FINE_LOCATION", 8000);
        await sh("pm grant " + CODON_PKG + " android.permission.ACCESS_COARSE_LOCATION", 8000);
        await sh("pm grant " + CODON_PKG + " android.permission.ACTIVITY_RECOGNITION", 8000);
        // 解包回来的是旧 appops 之外的纯数据目录，mock_location 仍要放行
        await allowMockLocation();
        push("mock_location", await sh("appops get " + CODON_PKG + " android:mock_location", 6000));
        await sh("am start -n " + CODON_PKG + "/.MainActivity", 12000);
        await sleep(12000);
        var now = await acctUidOf("", true);
        push("设备当前账号", now || "(空)");
        // 快照只恢复 /data/data；登录态的 KeyValDb（user_id / browse / device_type）
        // 必须在本实例上补写，否则 x-huid 为空、云同步/群组请求被判 headers invalid。
        // 每个实例用自己解析出的 ADB serial 和 frida 端口，避免把 vm0 的值写到兄弟实例。
        var kv = { ok: false, out: "" };
        var kvUid = now || uid;
        try {
            var kr = await runCmd(PYTHON, [KV_FIX, kvUid], 90000, {
                ADB_SERIAL: ADB_SERIAL,
                FRIDA_DEV: "127.0.0.1:" + FRIDA_PORT,
                PYTHONIOENCODING: "utf-8"
            });
            kv.out = String((kr.out || "") + (kr.ok ? "" : ("\n" + (kr.errout || "")))).trim().slice(-300);
            kv.ok = !!(kr.ok && kv.out.indexOf("uid=[" + kvUid + "]") >= 0
                && kv.out.indexOf("browse=[false]") >= 0
                && kv.out.indexOf("device_type=[3]") >= 0);
            push("KeyValDb 修复", kv.out || (kv.ok ? "ok" : "无输出"));
        } catch (e) {
            kv.out = String(e && e.message || e).slice(-200);
            push("KeyValDb 修复异常", kv.out);
        }
        var uidOk = !!(now && uid && now === uid);
        var okAll = uidOk && kv.ok;
        var act = await sh("dumpsys activity activities | grep -m1 topResumedActivity", 8000);
        push("前台", act);
        log(okAll ? "INFO" : "WARN", "[acct] 已切到快照 " + tag + "（账号 " + (now || uid || "?")
            + "，uidOk=" + uidOk + "，kvOk=" + kv.ok + "）");
        return { success: okAll, uid: now || uid, uidOk: uidOk, kvOk: kv.ok, steps: steps,
            hint: "登录态已从快照恢复，不会走登录流程；KeyValDb 已按本实例补写。" };
    } catch (e) {
        return { success: false, error: String(e && e.message || e), steps: steps };
    }
}

async function acctDelete(tag) {
    if (!ACCT_TAG_RE.test(String(tag || ""))) return { success: false, error: "tag 非法" };
    await sh("rm -f " + acctSnapPath(tag), 8000);
    return { success: true, tag: tag };
}

// ============ HTTP ============
const clients = new Set();
function broadcast(data) {
    if (clients.size === 0) return;
    const msg = "data: " + JSON.stringify(data) + "\n\n";
    for (const res of clients) {
        try {
            if (res.writableEnded || res.destroyed) { clients.delete(res); continue; }
            res.write(msg);
        } catch (e) {
            clients.delete(res);
        }
    }
}
// SSE 心跳：长时间没有数据时也发一行注释，防止浏览器/代理把连接当空闲断掉
setInterval(function () {
    for (const res of clients) {
        try {
            if (res.writableEnded || res.destroyed) { clients.delete(res); continue; }
            res.write(": ping\n\n");
        } catch (e) { clients.delete(res); }
    }
}, 15000).unref();
function log(level, message) {
    const time = new Date().toLocaleTimeString("zh-CN", { hour12: false });
    broadcast({ type: "log", time: time, level: level, message: message });
    console.log("[" + time + "] [" + level + "] " + message);
}

const MIME = {
    ".html": "text/html; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".js": "application/javascript; charset=utf-8",
    ".json": "application/json",
    ".png": "image/png",
    ".ico": "image/x-icon"
};
function serveFile(res, fp) {
    const ext = path.extname(fp).toLowerCase();
    try {
        const c = fs.readFileSync(fp);
        const head = { "Content-Type": MIME[ext] || "application/octet-stream" };
        // 页面改了以后刷新就能看到，不用清缓存
        if (ext === ".html") head["Cache-Control"] = "no-store";
        res.writeHead(200, head);
        res.end(c);
    } catch (e) {
        res.writeHead(404, { "Content-Type": "text/plain; charset=utf-8" });
        res.end("Not Found");
    }
}

// 多开时每实例独立配置文件，避免两个窗口互相覆盖起点/速度。
const SETTINGS_FILE = process.env.CAMPUS_SETTINGS
    ? (path.isAbsolute(process.env.CAMPUS_SETTINGS) ? process.env.CAMPUS_SETTINGS : path.join(__dirname, process.env.CAMPUS_SETTINGS))
    : path.join(__dirname, VM_INDEX ? ("settings." + VM_INDEX + ".json") : "settings.json");

// 前端/启动接口用的字段名 -> simState 字段名
const SETTING_ALIAS = { distance: "targetDistance", lat: "startLat", lon: "startLon" };
const SETTING_NUMS = ["startLat", "startLon", "speed", "targetDistance", "routeBearing", "trackBearing",
    "customDistance", "cadence", "patchCadence", "patchStride", "patchSteps"];
const SETTING_BOOLS = ["realismEnabled", "shakeEnabled", "patchRecordEnabled"];

// 只覆盖"确实传了值"的字段，0 这种合法值不会被当成空值丢掉
function applySettingsPatch(d) {
    if (!d || typeof d !== "object") return;
    const src = Object.assign({}, d);
    Object.keys(SETTING_ALIAS).forEach(function (k) {
        if (src[k] !== undefined && src[SETTING_ALIAS[k]] === undefined) src[SETTING_ALIAS[k]] = src[k];
    });
    SETTING_NUMS.forEach(function (k) {
        if (src[k] === undefined || src[k] === null || src[k] === "") return;
        const n = Number(src[k]);
        if (isFinite(n)) simState[k] = n;
    });
    SETTING_BOOLS.forEach(function (k) {
        if (src[k] !== undefined && src[k] !== null) simState[k] = !!src[k];
    });
    if (typeof src.routeType === "string" && ROUTE_TYPES.indexOf(src.routeType) >= 0) simState.routeType = src.routeType;
    if (Array.isArray(src.customWaypoints)) {
        simState.customWaypoints = src.customWaypoints
            .map(function (p) {
                if (!p) return null;
                const la = Number(p.lat !== undefined ? p.lat : p[0]);
                const lo = Number(p.lon !== undefined ? p.lon : p[1]);
                return isFinite(la) && isFinite(lo) ? { lat: la, lon: lo } : null;
            })
            .filter(Boolean);
    }
}

function loadSettings() {
    try {
        // 记事本 / PowerShell Set-Content 存出来的 JSON 会带 BOM，JSON.parse 直接抛
        // "Unexpected token \uFEFF"，以前这里是静默 catch，于是每次重启都悄悄退回默认值，
        // 页面上填的距离和实际跑的距离对不上。这里统一剥掉 BOM。
        const raw = String(fs.readFileSync(SETTINGS_FILE, "utf8")).replace(/^\uFEFF/, "");
        const d = JSON.parse(raw);
        applySettingsPatch(d);
        log("INFO", "已加载保存的设置");
        return true;
    } catch (e) {
        if (e && e.code !== "ENOENT") log("WARN", "读取设置失败(" + SETTINGS_FILE + "): " + e.message);
        return false;
    }
}
function saveSettings() {
    try {
        // 不带 BOM：'utf8' 写字符串不会加 BOM，但保险起见显式确认
        fs.writeFileSync(SETTINGS_FILE, JSON.stringify(simState, null, 2), "utf8");
        return true;
    } catch (e) {
        log("WARN", "设置保存失败: " + e.message);
        return false;
    }
}

let simState = {
    targetDistance: 2000, speed: 10,
    startLat: 21.6581736, startLon: 110.8267683,
    routeType: "track_400", routeBearing: 45, trackBearing: 90,
    customWaypoints: [],
    customDistance: 2000, realismEnabled: false,
    shakeEnabled: false, cadence: 170,
    patchRecordEnabled: false, patchCadence: 170, patchStride: 1.05, patchSteps: 0,
};
loadSettings();

// 启动时把"已保存的设置"同步到运行状态，避免 /api/status 和 /api/settings 报的数对不上
(function syncRuntimeFromSettings() {
    if (isFinite(Number(simState.targetDistance))) targetDistance = Number(simState.targetDistance);
    if (isFinite(Number(simState.speed))) speedKmh = Number(simState.speed);
    if (isFinite(Number(simState.startLat))) startLat = Number(simState.startLat);
    if (isFinite(Number(simState.startLon))) startLon = Number(simState.startLon);
    if (simState.routeType) routeType = simState.routeType;
    currentLat = startLat; currentLon = startLon;
})();

// 统一解析请求体：容忍 BOM（记事本/PowerShell 存的文件会带）、空体
function parseBody(buf) {
    let s = String(buf == null ? "" : buf).replace(/^\uFEFF/, "").trim();
    if (!s) return {};
    return JSON.parse(s);
}

const server = http.createServer(function(req, res) {
    const url = new URL(req.url, "http://localhost:" + PORT);

    // ---- 本地控制面的边界 ----
    // 1) 只接受回环 Host，挡 DNS rebinding；2) Origin 只允许本机面板端口；
    // 3) 所有 /api/* 与 /events 都要求随机令牌头（同时迫使浏览器预检）；
    // 4) 写接口只接受 application/json，拒绝表单/纯文本“简单请求”。
    res.setHeader("X-Content-Type-Options", "nosniff");
    res.setHeader("X-Frame-Options", "DENY");
    res.setHeader("Referrer-Policy", "no-referrer");
    res.setHeader("Cross-Origin-Resource-Policy", "same-site");

    const hostHeader = String(req.headers.host || "").toLowerCase();
    if (!ALLOWED_HOSTS.has(hostHeader)) {
        res.writeHead(421, { "Content-Type": "application/json; charset=utf-8" });
        res.end(JSON.stringify({ success: false, error: "只允许通过本机回环地址访问" }));
        return;
    }
    const originRaw = req.headers.origin;
    const origin = originRaw ? String(originRaw).toLowerCase() : "";
    if (origin && !ALLOWED_ORIGINS.has(origin)) {
        res.writeHead(403, { "Content-Type": "application/json; charset=utf-8" });
        res.end(JSON.stringify({ success: false, error: "不允许的请求来源" }));
        return;
    }
    if (origin) {
        res.setHeader("Access-Control-Allow-Origin", origin);
        res.setHeader("Access-Control-Allow-Headers", "Content-Type, X-Campus-Token");
        res.setHeader("Access-Control-Allow-Methods", "GET,POST,OPTIONS");
        res.setHeader("Vary", "Origin");
    }
    if (req.method === "OPTIONS") {
        if (!origin) { res.writeHead(403); res.end(); return; }
        const reqMethod = String(req.headers["access-control-request-method"] || "").toUpperCase();
        const reqHeaders = String(req.headers["access-control-request-headers"] || "")
            .split(",").map(function (s) { return s.trim().toLowerCase(); }).filter(Boolean);
        const extraHeader = reqHeaders.some(function (h) { return h !== "content-type" && h !== "x-campus-token"; });
        if ((reqMethod !== "GET" && reqMethod !== "POST") || extraHeader) { res.writeHead(403); res.end(); return; }
        res.writeHead(204); res.end(); return;
    }
    if (url.pathname === "/events" || url.pathname.indexOf("/api/") === 0) {
        if (!apiTokenValid(req.headers["x-campus-token"])) {
            res.writeHead(401, {
                "Content-Type": "application/json; charset=utf-8",
                "WWW-Authenticate": "CampusToken"
            });
            res.end(JSON.stringify({ success: false, error: "缺少或无效的本地 API 令牌，请从启动器给出的地址打开" }));
            return;
        }
        if (req.method === "POST" || req.method === "PUT" || req.method === "PATCH") {
            const ctype = String(req.headers["content-type"] || "").toLowerCase();
            if (!/^application\/json(?:\s*;|$)/.test(ctype)) {
                res.writeHead(415, { "Content-Type": "application/json; charset=utf-8" });
                res.end(JSON.stringify({ success: false, error: "写接口只接受 application/json" }));
                return;
            }
        }
    }

    if (url.pathname === "/events") {
        res.writeHead(200, {
            "Content-Type": "text/event-stream",
            "Cache-Control": "no-cache",
            "Connection": "keep-alive"
        });
        res.write("retry: 3000\n\n");
        // 首帧就把"连接状态 + 运行状态 + 当前设置"一次给全，刷新页面不会丢状态
        res.write("data: " + JSON.stringify(Object.assign({ type: "state", settings: simState }, runSummary())) + "\n\n");
        clients.add(res);
        req.on("close", function() { clients.delete(res); });
        return;
    }

    if (url.pathname === "/api/connect") {
        connectDevice().then(function (connResult) {
            res.writeHead(200, { "Content-Type": "application/json" });
            res.end(JSON.stringify({ success: connResult }));
        });
        return;
    }

    // 起跑前预热：把 provider 建好并把起点坐标灌进去。
    // 必须在 App 打开跑步页之前调用，否则 App 会把模拟器出厂点当成起点。
    if (url.pathname === "/api/prime") {
        let body = "";
        req.on("data", function(c) { body += c; });
        req.on("end", function() {
            let lat = simState.startLat, lon = simState.startLon;
            try {
                if (body) {
                    let o = parseBody(body);
                    if (o && isFinite(o.lat)) lat = Number(o.lat);
                    if (o && isFinite(o.lon)) lon = Number(o.lon);
                }
            } catch (pe) { /* body 不合法就用默认起点 */ }
            if (!isFinite(lat) || !isFinite(lon)) { lat = 0.0; lon = 0.0; }
            let wgs = gcj02ToWgs84(lat, lon);
            let outLat = wgs.lat + CALIB_LAT, outLon = wgs.lon + CALIB_LON;
            ensureTestProviders()
                .then(function () { return pushMockLocation(outLat, outLon); })
                .then(function () {
                    gpsPrimed = true;
                    log("INFO", "prime -> " + outLat.toFixed(7) + "," + outLon.toFixed(7));
                    return sh("dumpsys location | grep 'last location' | head -3", 6000);
                })
                .then(function (dump) {
                    res.writeHead(200, { "Content-Type": "application/json" });
                    res.end(JSON.stringify({ success: true, injected: { lat: outLat, lon: outLon }, dump: String(dump || "").trim() }));
                })
                .catch(function (e) {
                    res.writeHead(200, { "Content-Type": "application/json" });
                    res.end(JSON.stringify({ success: false, error: String(e && e.message || e) }));
                });
        });
        return;
    }

    if (url.pathname === "/api/settings") {
        if (req.method === "POST") {
            let b = "";
            req.on("data", function(c) { b += c; });
            req.on("end", function() {
                let ok = true, err = null;
                try {
                    applySettingsPatch(parseBody(b));
                    ok = saveSettings();
                } catch (e) { ok = false; err = e.message; }
                res.writeHead(ok ? 200 : 400, { "Content-Type": "application/json" });
                res.end(JSON.stringify({ success: ok, error: err, settings: simState }));
            });
        } else {
            res.writeHead(200, { "Content-Type": "application/json" });
            res.end(JSON.stringify({ settings: simState }));
        }
        return;
    }

    // 只算轨迹预览，不写设备、不改运行状态（前端地图用）
    if (url.pathname === "/api/preview" && req.method === "POST") {
        let body = "";
        req.on("data", function(c) { body += c; });
        req.on("end", function() {
            let d;
            try {
                d = parseBody(body);
            } catch (pe) {
                res.writeHead(400, { "Content-Type": "application/json" });
                res.end(JSON.stringify({ success: false, error: "请求体不是合法 JSON: " + pe.message }));
                return;
            }
            let result;
            try {
                const r = buildRoute(d);
                const pts = r.points || [];
                const stepN = Math.max(1, Math.ceil(pts.length / 1200));
                const out = [];
                for (let i = 0; i < pts.length; i += stepN) {
                    out.push([Number(pts[i].lat.toFixed(7)), Number(pts[i].lon.toFixed(7))]);
                }
                const last = pts.length ? pts[pts.length - 1] : null;
                if (last) {
                    const tail = [Number(last.lat.toFixed(7)), Number(last.lon.toFixed(7))];
                    const prev = out.length ? out[out.length - 1] : null;
                    if (!prev || prev[0] !== tail[0] || prev[1] !== tail[1]) out.push(tail);
                }
                result = {
                    success: out.length >= 2,
                    points: out,
                    totalDistance: Math.round((r.totalDistance || 0) * 10) / 10
                };
                if (!result.success) result.error = "轨迹点不足：自定义路线至少需要 2 个点";
            } catch (e) {
                result = { success: false, error: e.message };
            }
            res.writeHead(200, { "Content-Type": "application/json", "Cache-Control": "no-store" });
            res.end(JSON.stringify(result));
        });
        return;
    }

    if (url.pathname === "/api/start" && req.method === "POST") {
        let body = "";
        req.on("data", function(c) { body += c; });
        req.on("end", function() {
            let d;
            try {
                d = parseBody(body);
            } catch (pe) {
                res.writeHead(400, { "Content-Type": "application/json" });
                res.end(JSON.stringify({ success: false, error: "请求体不是合法 JSON: " + pe.message }));
                return;
            }
            applySettingsPatch(d);
            getCodoonStatus(function (cs) {
                const r = startRunning();
                if (r.success && cs.checked && cs.installed && !cs.onRunScreen) {
                    r.warning = "能开跑，但 App 现在不在跑步界面（" + cs.hint + "）：坐标会照常注入，却不一定被计入。建议先在 App 里进「户外跑步」点开始，再点这里的开始跑步。";
                    log("WARN", r.warning);
                }
                res.writeHead(r.success ? 200 : 400, { "Content-Type": "application/json" });
                res.end(JSON.stringify(r));
            });
        });
        return;
    }

    if (url.pathname === "/api/stop") {
        if (req.method !== "POST") { res.writeHead(405); res.end("Method Not Allowed"); return; }
        stopRunning();
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify(Object.assign({ success: true }, runSummary())));
        return;
    }

    if (url.pathname === "/api/status") {
        res.writeHead(200, { "Content-Type": "application/json", "Cache-Control": "no-store" });
        res.end(JSON.stringify(runSummary()));
        return;
    }

    if (url.pathname === "/api/codoon") {
        getCodoonStatus(function (st) {
            res.writeHead(200, { "Content-Type": "application/json", "Cache-Control": "no-store" });
            res.end(JSON.stringify(st));
        });
        return;
    }

    if (url.pathname === "/api/reset") {
        if (req.method !== "POST") { res.writeHead(405); res.end("Method Not Allowed"); return; }
        resetSim();
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify(Object.assign({ success: true }, runSummary())));
        return;
    }

    // 切账号：清本机应用数据（本地健康库一并清空，云端记录不受影响）
    if (url.pathname === "/api/wipe" && req.method === "POST") {
        wipeLocalData().then(function (r) {
            res.writeHead(r.success ? 200 : 500, { "Content-Type": "application/json", "Cache-Control": "no-store" });
            res.end(JSON.stringify(r));
        });
        return;
    }

    // 账号快照：登录过一次就存一份，以后切号靠恢复快照 → 不走登录流程 → 不需要验证码
    if (url.pathname === "/api/acct/list") {
        acctList().then(function (r) {
            res.writeHead(200, { "Content-Type": "application/json", "Cache-Control": "no-store" });
            res.end(JSON.stringify(r));
        });
        return;
    }
    if (url.pathname === "/api/acct/save" && req.method === "POST") {
        let body = "";
        req.on("data", function (c) { body += c; });
        req.on("end", function () {
            let d = {}; try { d = parseBody(body); } catch (e) {}
            acctSave(d.tag).then(function (r) {
                res.writeHead(r.success ? 200 : 500, { "Content-Type": "application/json" });
                res.end(JSON.stringify(r));
            });
        });
        return;
    }
    if (url.pathname === "/api/acct/restore" && req.method === "POST") {
        let body = "";
        req.on("data", function (c) { body += c; });
        req.on("end", function () {
            let d = {}; try { d = parseBody(body); } catch (e) {}
            acctRestore(d.tag).then(function (r) {
                res.writeHead(r.success ? 200 : 500, { "Content-Type": "application/json" });
                res.end(JSON.stringify(r));
            });
        });
        return;
    }
    if (url.pathname === "/api/acct/delete" && req.method === "POST") {
        let body = "";
        req.on("data", function (c) { body += c; });
        req.on("end", function () {
            let d = {}; try { d = parseBody(body); } catch (e) {}
            acctDelete(d.tag).then(function (r) {
                res.writeHead(200, { "Content-Type": "application/json" });
                res.end(JSON.stringify(r));
            });
        });
        return;
    }

    if (url.pathname === "/api/patch-codoon" && req.method === "POST") {
        let body = "";
        req.on("data", function(c) { body += c; });
        req.on("end", function() {
            try {
                const d = parseBody(body);
                const result = patchCodoonRecord(d);
                res.writeHead(200, { "Content-Type": "application/json" });
                res.end(JSON.stringify(result));
            } catch (e) {
                res.writeHead(400, { "Content-Type": "application/json" });
                res.end(JSON.stringify({ success: false, error: e.message }));
            }
        });
        return;
    }

    if (url.pathname === "/api/settime" && req.method === "POST") {
        let body = "";
        req.on("data", function(c) { body += c; });
        req.on("end", function() {
            try {
                const d = parseBody(body);
                var result = setSystemTime(d.date, d.time);
                res.writeHead(200, { "Content-Type": "application/json" });
                res.end(JSON.stringify(result));
            } catch(e) {
                res.writeHead(400, { "Content-Type": "application/json" });
                res.end(JSON.stringify({ success: false, error: e.message }));
            }
        });
        return;
    }

    if (url.pathname === "/api/restoretime") {
        var result = restoreSystemTime();
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify(result));
        return;
    }

    // ---- 一条龙 ----
    if (url.pathname === "/api/runner" && req.method === "POST") {
        let body = "";
        req.on("data", function(c) { body += c; });
        req.on("end", function() {
            let d = {};
            try { d = parseBody(body); } catch (pe) {
                res.writeHead(400, { "Content-Type": "application/json" });
                res.end(JSON.stringify({ success: false, error: "请求体不是合法 JSON: " + pe.message }));
                return;
            }
            const r = startRunner(d);
            res.writeHead(r.success ? 200 : 400, { "Content-Type": "application/json" });
            res.end(JSON.stringify(r));
        });
        return;
    }
    if (url.pathname === "/api/runner/stop" && req.method === "POST") {
        const r = stopRunner();
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify(r));
        return;
    }
    if (url.pathname === "/api/runner/status") {
        res.writeHead(200, { "Content-Type": "application/json", "Cache-Control": "no-store" });
        res.end(JSON.stringify({ success: true, runner: runnerSummary(), log: runnerLog.slice(-200) }));
        return;
    }
    if (url.pathname === "/api/runner/log") {
        const since = Number(url.searchParams.get("since") || 0);
        const rows = runnerLog.filter(function (r) { return r.n > since; });
        res.writeHead(200, { "Content-Type": "application/json", "Cache-Control": "no-store" });
        res.end(JSON.stringify({ success: true, seq: runnerSeq, lines: rows, runner: runnerSummary() }));
        return;
    }

    // ---- 兄弟实例 ----
    if (url.pathname === "/api/instances") {
        listInstances().then(function (rows) {
            res.writeHead(200, { "Content-Type": "application/json", "Cache-Control": "no-store" });
            res.end(JSON.stringify({ success: true, self: VM_INDEX, port: PORT, instances: rows }));
        }).catch(function (e) {
            res.writeHead(200, { "Content-Type": "text/plain; charset=utf-8" });
            res.end(JSON.stringify({ success: false, error: String(e && e.message || e) }));
        });
        return;
    }

    if (url.pathname.indexOf("/api/") === 0) {
        res.writeHead(404, { "Content-Type": "application/json; charset=utf-8" });
        res.end(JSON.stringify({ success: false, error: "接口不存在: " + url.pathname }));
        return;
    }

    // 静态文件：只允许 public 目录内的文件，挡掉 ../ 穿越
    let rel;
    try {
        rel = url.pathname === "/" ? "/index.html" : decodeURIComponent(url.pathname);
    } catch (e) {
        res.writeHead(400); res.end("Bad Request"); return;
    }
    const fp = path.resolve(PUBLIC_DIR, "." + rel);
    if (fp !== PUBLIC_DIR && fp.indexOf(PUBLIC_DIR + path.sep) !== 0) {
        log("WARN", "拦截了越界的静态请求: " + url.pathname);
        res.writeHead(403, { "Content-Type": "text/plain; charset=utf-8" });
        res.end("Forbidden");
        return;
    }
    serveFile(res, fp);
});

function shutdown(code) {
    try { stopRunning(); } catch (e) {}
    try { if (customTimeApplied) restoreSystemTime(); } catch (e) {}
    process.exit(code || 0);
}
process.on("SIGINT", function() { shutdown(0); });
process.on("SIGTERM", function() { shutdown(0); });

// 兜底：未捕获异常别悄悄死掉，先把可能被改过的系统时间还原
process.on("uncaughtException", function(err) {
    console.error("[FATAL] " + (err && err.stack ? err.stack : err));
    try { if (customTimeApplied) { restoreSystemTime(); console.error("[FATAL] 已尝试恢复真实时间"); } } catch (e) {}
    process.exit(1);
});

// 异步链里的漏网异常（比如 adb 子进程被 kill 时 reject）不能把进程带走：
// 之前 adb 掉线会让 unhandledRejection 直接杀死 node，页面上表现为"服务自己没了"。
process.on("unhandledRejection", function(err) {
    console.error("[WARN] 未处理的 Promise 拒绝: " + (err && err.stack ? err.stack : err));
});

server.on("error", function(err) {
    if (err && err.code === "EADDRINUSE") {
        console.error("\n[启动失败] 端口 " + PORT + " 已被占用。");
        console.error("  可能是上一次的校园跑服务还在后台，先关掉它；或者换个端口启动：");
        console.error("  PowerShell:  $env:PORT=3001; node server.js\n");
    } else {
        console.error("[启动失败] " + (err && err.message ? err.message : err));
    }
    process.exit(1);
});

// 启动阶段：连设备 / 纠正遗留时间设置。
// 先 listen 再连，避免连接慢导致页面打不开；连上后立刻广播状态。
server.listen(PORT, HOST, function() {
    log("INFO", "MuMu版服务已启动: http://" + HOST + ":" + PORT);
    if (OPEN_BROWSER) {
        exec('start "" "' + browserUrl(PORT, API_TOKEN) + '"', function() {});
    }
    console.log("\n========================================");
    console.log("  校园跑模拟器 (MuMu版)");
    if (process.env.CAMPUS_API_TOKEN) {
        console.log("  由启动器注入会话令牌；请从启动器打开控制面板。");
    } else {
        console.log("  请用下面带一次性会话令牌的地址打开（令牌在进程重启后失效）：");
        console.log("  " + browserUrl(PORT, API_TOKEN));
    }
    console.log("========================================\n");
    connectDevice().then(function () {
        checkAutoTimeOnStart();
    }).catch(function () {});
});

// 模拟器可能比服务起得晚：没连上时每 15 秒静默重试一次，连上后不再打扰
setInterval(function() {
    if (running || connected) return;
    connectDevice(true).catch(function () {});
}, 15000).unref();
