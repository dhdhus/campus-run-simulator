#!/usr/bin/env node
"use strict";

const fs = require("fs");
const path = require("path");
const net = require("net");
const http = require("http");
const crypto = require("crypto");
const { spawn, spawnSync } = require("child_process");

const ROOT = path.resolve(__dirname, "..");
const APP = path.join(ROOT, "app");
const RUNTIME = path.join(APP, "runtime");
const ADB = path.join(RUNTIME, "adb.exe");
const PY = path.join(RUNTIME, "python", "python.exe");
const FRIDA_SERVER_LOCAL = path.join(RUNTIME, "frida", "frida-server");
const LOGS = path.join(ROOT, "logs");
const CONFIG_DIR = path.join(ROOT, "config");
const STATE_FILE = path.join(LOGS, "launcher-state.json");
const CONFIG_FILE = path.join(CONFIG_DIR, "campusrun.json");
const CONSENT_FILE = path.join(LOGS, "consent.json");
const CONSENT_VERSION = "2026-12-23-source-1";

fs.mkdirSync(LOGS, { recursive: true });
fs.mkdirSync(CONFIG_DIR, { recursive: true });

function stamp() {
    const d = new Date();
    const p = n => String(n).padStart(2, "0");
    return p(d.getHours()) + ":" + p(d.getMinutes()) + ":" + p(d.getSeconds());
}
function log(msg) { console.log("[" + stamp() + "] " + msg); }
function warn(msg) { console.error("[" + stamp() + "] [!] " + msg); }
function sleepSync(ms) { Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms); }
function sleep(ms) { return new Promise(r => setTimeout(r, ms)); }

function run(file, args, opt) {
    opt = opt || {};
    const r = spawnSync(file, args, {
        cwd: opt.cwd || ROOT,
        env: opt.env || process.env,
        encoding: "utf8",
        timeout: opt.timeout || 15000,
        windowsHide: true,
        maxBuffer: 16 * 1024 * 1024,
    });
    return {
        ok: !r.error && r.status === 0,
        status: r.status,
        out: String(r.stdout || "").trim(),
        err: String(r.stderr || "").trim(),
        error: r.error,
    };
}

function loadConfig() {
    let raw;
    try { raw = JSON.parse(fs.readFileSync(CONFIG_FILE, "utf8").replace(/^\uFEFF/, "")); }
    catch (e) { throw new Error("读取配置失败 " + CONFIG_FILE + ": " + e.message); }
    const cfg = Object.assign({
        instances: [0],
        mumuDir: "auto",
        startEmulator: true,
        prepareDevice: true,
        openBrowser: true,
        startTimeoutSeconds: 90,
    }, raw);
    if (!Array.isArray(cfg.instances) || !cfg.instances.length) throw new Error("instances 必须是非空数组，例如 [0] 或 [0,1]");
    cfg.instances = cfg.instances.map(Number);
    if (cfg.instances.some(n => !Number.isInteger(n) || n < 0 || n > 7)) throw new Error("instances 仅支持 0..7");
    if (new Set(cfg.instances).size !== cfg.instances.length) throw new Error("instances 不能重复");
    return cfg;
}

function normalizeMumuDir(p) {
    if (!p) return "";
    const abs = path.resolve(String(p));
    const directCli = path.join(abs, "mumu-cli.exe");
    if (fs.existsSync(directCli)) return abs;
    const nested = path.join(abs, "nx_main");
    if (fs.existsSync(path.join(nested, "mumu-cli.exe"))) return nested;
    return "";
}

function findMumuRoot(cfg) {
    const configured = cfg.mumuDir && cfg.mumuDir !== "auto" ? normalizeMumuDir(cfg.mumuDir) : "";
    if (configured) return configured;
    const envDir = normalizeMumuDir(process.env.CAMPUS_MUMU_DIR);
    if (envDir) return envDir;
    const fromWhere = run("where.exe", ["mumu-cli.exe"], { timeout: 5000 });
    for (const line of fromWhere.out.split(/\r?\n/)) {
        const hit = normalizeMumuDir(path.dirname(line.trim()));
        if (hit) return hit;
    }
    const candidates = [];
    for (const drive of ["C", "D", "E", "F", "G", "H"]) {
        for (const rel of [
            "MUMU\\MuMuPlayer",
            "MuMuPlayer",
            "Program Files\\Netease\\MuMuPlayer",
            "Program Files\\Netease\\MuMuPlayer-12.0",
            "Program Files\\Netease\\MuMu Player 12",
            "Program Files\\MuMuPlayer",
            "Program Files (x86)\\Netease\\MuMuPlayer",
            "Program Files (x86)\\Netease\\MuMuPlayer-12.0",
        ]) {
            candidates.push(path.join(drive + ":\\", rel));
        }
    }
    for (const c of candidates) {
        const hit = normalizeMumuDir(c);
        if (hit) return hit;
    }
    return "";
}

function runAdb(args, timeout) {
    return run(ADB, args, { timeout: timeout || 15000 });
}
function adbShell(serial, cmd, timeout) {
    return runAdb(["-s", serial, "shell", cmd], timeout);
}
function adbConnected(serial) {
    runAdb(["connect", serial], 6000);
    const r = adbShell(serial, "echo ok", 8000);
    return r.ok && /\bok\b/.test(r.out);
}

function portOpen(port) {
    return new Promise(resolve => {
        let settled = false;
        const s = net.createConnection({ host: "127.0.0.1", port });
        const done = v => { if (!settled) { settled = true; try { s.destroy(); } catch (e) {} resolve(v); } };
        s.setTimeout(700, () => done(false));
        s.once("connect", () => done(true));
        s.once("error", () => done(false));
    });
}

function httpJson(port, urlPath, apiToken) {
    return new Promise(resolve => {
        const req = http.get({
            host: "127.0.0.1", port, path: urlPath || "/api/instances", timeout: 1800,
            headers: { "X-Campus-Token": apiToken || "" }
        }, res => {
            let body = "";
            res.setEncoding("utf8");
            res.on("data", c => { if (body.length < 1024 * 1024) body += c; });
            res.on("end", () => {
                let data = null;
                try { data = JSON.parse(body); } catch (e) {}
                resolve({ status: res.statusCode, data, body });
            });
        });
        req.on("timeout", () => req.destroy());
        req.on("error", () => resolve({ status: 0, data: null, body: "" }));
    });
}

async function waitFor(ms, label, fn) {
    const end = Date.now() + ms;
    let last = false;
    while (Date.now() < end) {
        last = await fn();
        if (last) return true;
        await sleep(1500);
    }
    return false;
}

async function ensureAndroid(vm, cfg, mumuRoot) {
    const adbPort = 16384 + 32 * vm;
    const serial = "127.0.0.1:" + adbPort;
    if (adbConnected(serial)) {
        log("实例 " + vm + " 已在线 (" + serial + ")");
        return serial;
    }
    if (!cfg.startEmulator) {
        throw new Error("实例 " + vm + " 的 adb " + serial + " 不可用，且配置 startEmulator=false");
    }
    const cli = path.join(mumuRoot, "mumu-cli.exe");
    log("实例 " + vm + " 未启动，请求 MuMu 拉起 ...");
    const child = spawn(cli, ["control", "--vmindex", String(vm), "launch"], {
        cwd: mumuRoot, detached: true, stdio: "ignore", windowsHide: true,
    });
    child.unref();
    const timeoutMs = Math.max(15, Number(cfg.startTimeoutSeconds) || 90) * 1000;
    const ok = await waitFor(timeoutMs, "android", () => adbConnected(serial));
    if (!ok) throw new Error("实例 " + vm + " 启动超时；请确认 MuMu 中存在这个实例且已初始化 Android");
    log("实例 " + vm + " Android 已就绪");
    return serial;
}

function fridaProbe(port) {
    const code = "import sys,frida; d=frida.get_device_manager().add_remote_device(sys.argv[1]); print(len(d.enumerate_processes()))";
    const r = run(PY, ["-c", code, "127.0.0.1:" + port], {
        timeout: 18000, env: Object.assign({}, process.env, { PYTHONUTF8: "1" }),
    });
    const n = Number(r.out.split(/\r?\n/).filter(Boolean).pop());
    return r.ok && Number.isFinite(n) && n > 0;
}

async function prepareDevice(vm, serial) {
    log("实例 " + vm + " 准备设备环境 ...");
    const root = adbShell(serial, "id", 10000);
    if (!/uid=0/.test(root.out)) {
        runAdb(["-s", serial, "root"], 15000);
        await sleep(2500);
        runAdb(["connect", serial], 6000);
        if (!await waitFor(20000, "root", async () => /uid=0/.test(adbShell(serial, "id", 8000).out))) {
            throw new Error("实例 " + vm + " adb root 失败，无法准备位置与 Frida 环境");
        }
    }
    const settings = [
        "appops set com.huawei.health android:mock_location allow",
        "settings put secure mock_location 1",
        "settings put global cached_apps_freezer disabled",
        "dumpsys deviceidle whitelist +com.huawei.health",
        "dumpsys deviceidle whitelist +com.android.localtransport",
        "dumpsys deviceidle whitelist +com.android.location.fused",
        "am set-standby-bucket com.huawei.health active",
    ];
    for (const c of settings) {
        const r = adbShell(serial, c, 12000);
        if (!r.ok && r.status !== 0) warn("设置未成功: " + c + " " + (r.err || r.out || "").slice(0, 120));
    }

    const exists = adbShell(serial, "test -f /data/local/tmp/frida-server && echo yes", 10000);
    if (!/yes/.test(exists.out)) {
        log("实例 " + vm + " 首次部署 frida-server（约 114 MB）...");
        const pushed = runAdb(["-s", serial, "push", FRIDA_SERVER_LOCAL, "/data/local/tmp/frida-server"], 180000);
        if (!pushed.ok) throw new Error("推送 frida-server 失败: " + (pushed.err || pushed.out || (pushed.error && pushed.error.message)));
    }
    const chmod = adbShell(serial, "chmod 755 /data/local/tmp/frida-server", 10000);
    if (!chmod.ok) throw new Error("chmod frida-server 失败: " + (chmod.err || chmod.out));

    const ps = adbShell(serial, "ps -A | grep frida-server", 10000);
    if (!/frida-server/.test(ps.out)) {
        runAdb(["-s", serial, "shell", "cd /data/local/tmp && nohup ./frida-server >/data/local/tmp/frida.log 2>&1 </dev/null &"], 3500);
        await sleep(1800);
    }
    const fridaPort = 27042 + vm;
    runAdb(["-s", serial, "forward", "--remove", "tcp:" + fridaPort], 8000);
    const fw = runAdb(["-s", serial, "forward", "tcp:" + fridaPort, "tcp:27042"], 8000);
    if (!fw.ok) throw new Error("建立 Frida 转发失败: " + (fw.err || fw.out));
    const alive = await waitFor(18000, "frida", async () => fridaProbe(fridaPort));
    if (!alive) throw new Error("实例 " + vm + " frida-server 未响应（127.0.0.1:" + fridaPort + "）");
    log("实例 " + vm + " 设备准备完成（root / 模拟位置 / 后台白名单 / Frida）");
}

function ensureSettings(vm) {
    const name = vm === 0 ? "settings.json" : "settings." + vm + ".json";
    const target = path.join(CONFIG_DIR, name);
    if (!fs.existsSync(target)) {
        const example = path.join(CONFIG_DIR, "settings.example.json");
        fs.copyFileSync(example, target);
    }
    return target;
}

async function ensureServer(vm, cfg, mumuRoot, owned, apiToken) {
    const port = 3000 + vm;
    if (await portOpen(port)) {
        const probe = await httpJson(port, "/api/instances", apiToken);
        if (probe.status === 200 && probe.data && probe.data.success === true && probe.data.self === vm) {
            log("实例 " + vm + " 服务已在运行: http://127.0.0.1:" + port);
            return;
        }
        throw new Error("端口 " + port + " 已被其他程序占用");
    }
    const settingsFile = ensureSettings(vm);
    const env = Object.assign({}, process.env, {
        PORT: String(port),
        CAMPUS_VM_INDEX: String(vm),
        CAMPUS_ADB_PORT: String(16384 + 32 * vm),
        CAMPUS_ADB_SERIAL: "127.0.0.1:" + (16384 + 32 * vm),
        CAMPUS_ALLOWED_VMS: cfg.instances.join(","),
        CAMPUS_HOST: "127.0.0.1",
        CAMPUS_NO_BROWSER: "1",
        CAMPUS_MUMU_CLI: path.join(mumuRoot, "mumu-cli.exe"),
        CAMPUS_MUMU_DIR: mumuRoot,
        CAMPUS_ADB: ADB,
        CAMPUS_PY: PY,
        CAMPUS_RUNNER: path.join(APP, "lib", "run_mm.py"),
        CAMPUS_KV_FIX: path.join(APP, "lib", "_kv_fix.py"),
        CAMPUS_SETTINGS: path.relative(APP, settingsFile),
        CAMPUS_RUN_LOG: path.join(LOGS, "run"),
        CAMPUS_ACCOUNT_DIR: path.join(LOGS, "account_snapshots"),
        CAMPUS_API_TOKEN: apiToken,
        PYTHONUTF8: "1",
        PYTHONIOENCODING: "utf-8",
    });
    fs.mkdirSync(env.CAMPUS_RUN_LOG, { recursive: true });
    const logFile = path.join(LOGS, "server.vm" + vm + ".log");
    const fd = fs.openSync(logFile, "a");
    const child = spawn(process.execPath, [path.join(APP, "server.js")], {
        cwd: APP, env, detached: true, windowsHide: true, stdio: ["ignore", fd, fd],
    });
    child.unref();
    fs.closeSync(fd);
    if (!child.pid) throw new Error("无法启动实例 " + vm + " 服务进程");
    owned.push({ vm, pid: child.pid, port, startedAt: new Date().toISOString() });
    const ready = await waitFor(25000, "server", async () => {
        const probe = await httpJson(port, "/api/instances", apiToken);
        return probe.status === 200 && probe.data && probe.data.success === true;
    });
    if (!ready) throw new Error("实例 " + vm + " 服务未在端口 " + port + " 就绪，请查看 " + logFile);
    log("实例 " + vm + " 服务已启动: http://127.0.0.1:" + port);
    return port;
}

function taskkill(pid) {
    return run("taskkill.exe", ["/PID", String(pid), "/T", "/F"], { timeout: 15000 });
}

function listenerPid(port) {
    const r = run("netstat.exe", ["-ano", "-p", "tcp"], { timeout: 10000 });
    for (const line of r.out.split(/\r?\n/)) {
        const t = line.trim().split(/\s+/);
        if (t.length >= 5 && /LISTENING$/i.test(t[t.length - 2]) && new RegExp(":" + port + "$").test(t[1])) {
            return Number(t[t.length - 1]);
        }
    }
    return 0;
}

function loadState() {
    try { return JSON.parse(fs.readFileSync(STATE_FILE, "utf8")); }
    catch (e) { return { owned: [] }; }
}
function saveState(state) {
    fs.writeFileSync(STATE_FILE, JSON.stringify(Object.assign({ updatedAt: new Date().toISOString() }, state), null, 2) + "\n", "utf8");
}

function checkRuntime(cfg) {
    const required = [
        path.join(APP, "server.js"),
        path.join(APP, "public", "index.html"),
        ADB,
        PY,
        FRIDA_SERVER_LOCAL,
        path.join(APP, "lib", "run_mm.py"),
        path.join(APP, "lib", "daystat_insert.py"),
        path.join(APP, "lib", "frida", "steps_direct.py"),
        path.join(APP, "runtime", "node", "node.exe"),
        path.join(CONFIG_DIR, "settings.example.json"),
    ];
    const missing = required.filter(f => !fs.existsSync(f));
    if (missing.length) throw new Error("部署包缺少文件:\n  " + missing.join("\n  "));
    const mumuRoot = findMumuRoot(cfg);
    if (!mumuRoot) throw new Error("未找到 mumu-cli.exe。请安装 MuMu Player 12，或在 config/campusrun.json 中把 mumuDir 设为 nx_main 路径");
    const probeCode = [
        "import sys, frida",
        "sys.path.insert(0, sys.argv[1])",
        "import vdump",
        "print('python=' + sys.version.split()[0] + ' frida=' + getattr(frida, '__version__', 'ok'))",
    ].join("; ");
    const py = run(PY, ["-c", probeCode, path.join(APP, "lib")], {
        timeout: 25000,
        env: Object.assign({}, process.env, { PYTHONUTF8: "1" }),
    });
    if (!py.ok) throw new Error("内置 Python/Frida 运行库自检失败: " + (py.err || py.out));
    const nd = run(path.join(APP, "runtime", "node", "node.exe"), ["--version"], { timeout: 8000 });
    if (!nd.ok) throw new Error("内置 Node 自检失败: " + (nd.err || nd.out));
    log("运行库自检通过: node " + nd.out + ", " + (py.out.split(/\r?\n/).pop() || ""));
    log("MuMu 目录: " + mumuRoot);
    return mumuRoot;
}

function parseArgs(argv) {
    const out = { action: "start", flags: {} };
    if (argv[0] && ["start", "stop", "check"].includes(argv[0])) out.action = argv.shift();
    while (argv.length) {
        const a = argv.shift();
        if (a === "--no-browser") out.flags.openBrowser = false;
        else if (a === "--no-prepare") out.flags.prepareDevice = false;
        else if (a === "--no-start-emulator") out.flags.startEmulator = false;
        else if (a === "--accept-disclaimer") out.flags.acceptDisclaimer = true;
        else if (a === "--instances" && argv.length) out.flags.instances = argv.shift().split(",").map(s => Number(s.trim()));
        else if (a === "--mumu-dir" && argv.length) out.flags.mumuDir = argv.shift();
        else throw new Error("未知参数: " + a);
    }
    return out;
}

function requireConsent(alreadyAccepted) {
    try {
        const saved = JSON.parse(fs.readFileSync(CONSENT_FILE, "utf8"));
        if (saved && saved.accepted === true && saved.termsVersion === CONSENT_VERSION) return true;
    } catch (e) {}
    if (alreadyAccepted) {
        saveConsent();
        log("已通过命令行参数确认风险告知，记录保存在 logs/consent.json");
        return true;
    }
    const notice = [
        "",
        "==================== 使用前确认 ====================",
        "本项目是独立技术研究代码，与华为、MuMu、任何学校或运动平台均无关联。",
        "它会使用调试/root/Frida、修改应用数据与模拟定位，可能导致数据丢失、账号封禁或纪律处分。",
        "仅可对你本人或已获明确授权且有备份的测试设备、测试账号使用。",
        "不得用于代跑、伪造体测/成绩、规避考核或任何违法侵权用途。",
        "这不是法律意见，也不能保证完全免责。全文见 DISCLAIMER.md。",
        "====================================================",
        "",
    ].join("\n");
    console.log(notice);
    if (!process.stdin.isTTY) {
        warn("当前不是交互终端。阅读 DISCLAIMER.md 后，可用 --accept-disclaimer 表示确认；未确认不会启动。");
        return false;
    }
    process.stdout.write("如已完整阅读并同意 DISCLAIMER.md 与 ACCEPTABLE_USE.md，请输入 AGREE 后回车：");
    const buf = Buffer.alloc(128);
    let n = 0;
    try { n = fs.readSync(0, buf, 0, buf.length, null); } catch (e) { n = 0; }
    const answer = buf.subarray(0, Math.max(0, n)).toString("utf8").trim();
    if (answer !== "AGREE") {
        warn("未输入 AGREE，已取消启动。除日志目录外未修改任何内容。");
        return false;
    }
    saveConsent();
    log("已记录首次风险确认（logs/consent.json，仅含条款版本与时间）");
    return true;
}

function saveConsent() {
    fs.mkdirSync(LOGS, { recursive: true });
    fs.writeFileSync(CONSENT_FILE, JSON.stringify({
        accepted: true,
        termsVersion: CONSENT_VERSION,
        acceptedAt: new Date().toISOString(),
    }, null, 2), "utf8");
}

async function commandStart(cfg, apiToken) {
    const mumuRoot = checkRuntime(cfg);
    const existing = loadState();
    const owned = [];
    const ports = [];
    try {
        for (const vm of cfg.instances) {
            const serial = await ensureAndroid(vm, cfg, mumuRoot);
            if (cfg.prepareDevice) await prepareDevice(vm, serial);
            ports.push(await ensureServer(vm, cfg, mumuRoot, owned, apiToken));
        }
        const old = Array.isArray(existing.owned) ? existing.owned.filter(x => !owned.some(y => y.pid === x.pid)) : [];
        saveState({ owned: old.concat(owned), apiToken });
        log("就绪。实例: " + cfg.instances.join(", ") + "；地址: " + ports.map(p => "http://127.0.0.1:" + p).join("  "));
        if (cfg.openBrowser) {
            const child = spawn("cmd.exe", ["/c", "start", "", "http://127.0.0.1:" + ports[0] + "/#token=" + apiToken], {
                detached: true, stdio: "ignore", windowsHide: true,
            });
            child.unref();
        }
        return 0;
    } catch (e) {
        warn(e.message);
        for (const x of owned) {
            if (listenerPid(x.port) === x.pid) taskkill(x.pid);
        }
        warn("启动失败，本次已拉起的服务已回滚。详见 logs 目录。");
        return 1;
    }
}

function commandStop() {
    const state = loadState();
    const rows = Array.isArray(state.owned) ? state.owned : [];
    let left = 0;
    for (const row of rows) {
        const pidNow = listenerPid(row.port);
        if (pidNow === row.pid) {
            const r = taskkill(row.pid);
            if (r.ok) log("已停止实例 " + row.vm + " (PID " + row.pid + ", 端口 " + row.port + ")");
            else { warn("停止 PID " + row.pid + " 失败: " + (r.err || r.out)); left++; }
        } else {
            log("跳过实例 " + row.vm + "：记录的 PID " + row.pid + " 已不监听端口 " + row.port);
        }
    }
    if (left) {
        warn("有 " + left + " 个进程未能停止");
        return 1;
    }
    saveState({ owned: [], apiToken: null });
    log("服务已停止（设置、日志、账号快照均保留）");
    return 0;
}

async function main() {
    try {
        const opts = parseArgs(process.argv.slice(2));
        const cfg = Object.assign(loadConfig(), opts.flags);
        // 覆写参数时重新做一次实例校验
        if (!Array.isArray(cfg.instances) || !cfg.instances.length || cfg.instances.some(n => !Number.isInteger(n) || n < 0 || n > 7)) {
            throw new Error("instances 必须是 0..7 之间的非空数组");
        }
        if (opts.action === "stop") process.exit(commandStop());
        if (opts.action === "check") { checkRuntime(cfg); return; }
        if (!requireConsent(opts.flags.acceptDisclaimer === true)) process.exit(3);
        const oldState = loadState();
        const apiToken = (typeof oldState.apiToken === "string" && /^[A-Za-z0-9_-]{32,256}$/.test(oldState.apiToken))
            ? oldState.apiToken
            : crypto.randomBytes(32).toString("base64url");
        process.exit(await commandStart(cfg, apiToken));
    } catch (e) {
        warn(e.message);
        process.exit(1);
    }
}
main();
