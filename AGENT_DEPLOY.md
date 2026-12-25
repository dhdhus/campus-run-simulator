# Agent 部署与使用教程（Windows）

这份文档写给**替人部署项目的 AI agent**，也写给想自己动手的人。目标：从 GitHub 上的仓库出发，在本机把运行时装配齐、通过环境自检，并按需启动/停止校园跑控制面板。

> 开始前请阅读 [`DISCLAIMER.md`](DISCLAIMER.md)、[`ACCEPTABLE_USE.md`](ACCEPTABLE_USE.md) 与 [`SECURITY.md`](SECURITY.md)。本项目是非官方研究代码，只应在你本人或已获明确授权的隔离测试设备、模拟器、账号与数据上运行；不得用于代跑、伪造体测/成绩或规避考核。

## 0. 给 Agent 的一句话任务

> 克隆 `https://github.com/dhdhus/campus-run-simulator.git`，在仓库根目录运行 `powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\bootstrap.ps1` 装配 `app\runtime`，再用 `app\runtime\node\node.exe launcher\campus.js check` 通过自检。若本机未装 MuMu Player 12 或未创建安卓实例，停下并告诉我缺什么；不要自行安装/重装模拟器、不要动我已有的模拟器实例和账号。完成后把自检输出、运行时版本和启动/停止命令发给我。

## 1. 前置条件

| 项目 | 要求 | 是否由仓库脚本处理 |
|---|---|---|
| 操作系统 | Windows 10/11 x64；PowerShell 5.1+；系统自带 `curl.exe`（Windows 10 1803+ 均带，位于 `C:\Windows\System32\curl.exe`） | 脚本使用，不安装 |
| 网络 | 能访问 Node.js / python.org / PyPI / Google Android / GitHub Releases 官方源；或提前准备好离线缓存（见 §3） | 否 |
| Node.js + 内置 Python/Frida + ADB + `frida-server` | 版本固定为 Node `24.22.1`、CPython `3.12.10`（embeddable）、Frida `16.7.19`（win_amd64 wheel + android-x86_64 `frida-server`）、Android Platform-Tools `37.0.3` | **是**，`scripts/bootstrap.ps1` 下载、校验并装配到 `app\runtime`（git 忽略） |
| MuMu Player 12（NX 内核） | 已安装，且至少创建 1 个安卓实例（默认用实例 0）；`mumu-cli.exe` 一般在 `<MuMu>\MuMuPlayer\nx_main\` | 否。脚本只寻找/调用它，不安装、不重装 |
| 华为运动健康 APK | 从合法渠道自备，自行安装到上述实例并完成首次登录（本仓库不含 APK，也不代装） | 否 |
| 硬件 | CPU 虚拟化已开启；足够磁盘（运行时解压后约 316 MB，下载缓存约 124 MB） | 否 |

安装完 MuMu 后如果 `mumu-cli.exe` 不在 PATH，也没被自动探测到，用 `--mumu-dir "<…\MuMuPlayer\nx_main>"` 或在 `config/campusrun.json` 里写 `"mumuDir"` 告诉启动器位置。

## 2. 最短路径（已装好 MuMu）

在 PowerShell 中：

```powershell
git clone https://github.com/dhdhus/campus-run-simulator.git
cd campus-run-simulator

# 1) 装配运行时（下载 → SHA-256 校验 → 在临时目录解压自检 → 原子替换到 app\runtime）
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\bootstrap.ps1

# 2) 只读自检：不启动模拟器、不碰设备、不启动 HTTP 服务
.\app\runtime\node\node.exe .\launcher\campus.js check --mumu-dir "E:\MUMU\MuMuPlayer\nx_main"

# 3) 首次启动（会拉起模拟器实例、配置设备、启动本地控制面板；请确认是你自己的隔离测试实例）
.\启动校园跑.cmd
```

`check` 通过时应看到两行（路径随机器不同）：

```text
运行库自检通过: node v24.22.1, python=3.12.10 frida=16.7.19
MuMu 目录: E:\MUMU\MuMuPlayer\nx_main
```

`check` 是幂等只读的，可作为部署验收判据。它检查：`app/server.js`、`app/public/index.html`、`app/lib/run_mm.py`、`app/lib/daystat_insert.py`、`app/lib/frida/steps_direct.py`、`config/settings.example.json`、内置 `adb.exe` 及两个 DLL、内置 `python.exe`、`frida-server`、内置 `node.exe`；然后用内置 Python 实际 `import frida; import vdump`，并运行内置 `node --version`。

## 3. bootstrap.ps1 参数与行为

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\bootstrap.ps1 [-CacheDir <目录>] [-Offline] [-Force] [-CheckOnly]
```

| 参数 | 说明 |
|---|---|
| `-CacheDir <目录>` | 下载缓存目录，默认 `%LOCALAPPDATA%\CampusRunDeploy\cache`。可指向已有缓存或共享盘。 |
| `-Offline` | 完全不联网，只接受缓存里已存在且大小、SHA-256 都匹配官方固定值的归档。缺任何一个都会报错退出。 |
| `-Force` | 即使 `app\runtime` 已通过校验也重建；旧的 `app\runtime` 会先移到 `app\.runtime-backup`（替换前会先删除更早的备份）。 |
| `-CheckOnly` | 只校验已安装的 `app\runtime`（哈希 + 版本 + Python/Frida 导入 + 节点探测），不下载不写入。 |

固定下载清单（`scripts\bootstrap.ps1` 中的 `$Artifacts` 是唯一权威源）：

| 文件 | 大小（字节） | SHA-256 | 官方来源 |
|---|---:|---|---|
| `node-v24.22.1-win-x64.zip` | 37,748,064 | `d2046d28c2c3dcd211ac5145c0bf30e2047ef9dfb306693c8c6e2eccd8b95fa5` | `https://nodejs.org/dist/v24.22.1/node-v24.22.1-win-x64.zip` |
| `python-3.12.10-embed-amd64.zip` | 11,133,606 | `4acbed6dd1c744b0376e3b1cf57ce906f9dc9e95e68824584c8099a63025a3c3` | `https://www.python.org/ftp/python/3.12.10/python-3.12.10-embed-amd64.zip` |
| `frida-16.7.19-cp37-abi3-win_amd64.whl` | 33,813,390 | `9b2e2c7754b97035784a879723ae2f42f1f63c0fed51924c40c021252ec9ac75` | `https://files.pythonhosted.org/packages/71/6d/aaa8ed547ffe79328e6f35dd1012a938b9b37e7be9985a84cf17518b1c32/frida-16.7.19-cp37-abi3-win_amd64.whl` |
| `platform-tools_r37.0.3-win.zip` | 8,188,601 | `89d108360a3bf2924d3bea837239edaccc22fd6ff5befd3787c4348a9fe4f09d` | `https://dl.google.com/android/repository/platform-tools_r37.0.3-win.zip` |
| `frida-server-16.7.19-android-x86_64.xz` | 32,815,140 | `4bc938db27cbe1fec859e28f6bd34d269995a719de2f10e97e28c1bdcd9416c7` | `https://github.com/frida/frida/releases/download/16.7.19/frida-server-16.7.19-android-x86_64.xz` |

行为要点：

- 先校验缓存；缓存文件大小或哈希不对会被删除并重新下载；`-Offline` 下则直接失败，不会使用坏文件。
- 下载由 `curl.exe --continue-at -` 写入 `<文件>.part` 做断点续传，最多重试 5 次；下载完成后大小和 SHA-256 必须与上表一致，否则拒绝安装。已校验通过的缓存文件在后续运行时直接复用。
- 解压与拼装只在 `app\.runtime-staging-<时间>-<pid>\` 里进行，**自检全部通过后才替换** `app\runtime`；中途失败会清理 staging，原有 `app\runtime` 保持不动。
- `app\runtime` 内含 `runtime-manifest.json`（版本与归档指纹）；安装后的关键文件哈希、版本号、Frida 导入会在每次 `bootstrap` / `-CheckOnly` 时复核。
- 退出码：`0` 成功（含“已安装且校验通过，跳过”）；`1` 任何失败（缓存缺失/哈希不符/下载失败/自检失败/替换失败）。
- 只包含运行所需最小集：Node 的 `node.exe` 与 `LICENSE`；embeddable CPython（含 `frida` wheel 解包）；Platform-Tools 的 `adb.exe`、`AdbWinApi.dll`、`AdbWinUsbApi.dll`；解压后的 `frida-server`；以及各许可证文本（`app\runtime\licenses\`、`app\runtime\python\LICENSE.txt`、`app\runtime\node\LICENSE`）。

手动重建/复查：

```powershell
# 复查（只读）
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\bootstrap.ps1 -CheckOnly

# 用已有缓存离线重建（例如升级或文件损坏后）
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\bootstrap.ps1 -Offline -CacheDir D:\runtime-cache -Force
```

## 4. 配置

`config/campusrun.json`（仓库内，可提交的模板）：

```json
{
  "instances": [0],
  "mumuDir": "auto",
  "startEmulator": true,
  "prepareDevice": true,
  "openBrowser": true,
  "startTimeoutSeconds": 90
}
```

- `instances`：要操作的 MuMu 实例序号（`0..7`），默认 `[0]`；每个实例占用 HTTP 端口 `3000+vm`、ADB 端口 `16384+32*vm`、Frida 端口 `27042+vm`。多开示例：`[0,1]`。
- `mumuDir`：`nx_main` 目录（含 `mumu-cli.exe`）或它的上级 `MuMuPlayer` 目录；`"auto"` 时依次探测环境变量 `CAMPUS_MUMU_DIR`、`where mumu-cli.exe`、各盘常见安装路径。也可以每次用 `--mumu-dir "<路径>"` 临时指定（优先级最高）。
- `startEmulator`：实例离线时是否允许调用 `mumu-cli.exe control --vmindex N launch` 拉起。不允许就设 `false`。
- `prepareDevice`：启动时是否做设备准备（`adb root`、模拟位置授权、关闭 cached_apps_freezer、`deviceidle` 白名单、`am set-standby-bucket`、推送并启动 `frida-server`、建立端口转发）。
- `openBrowser`：就绪后是否打开默认浏览器进入控制面板；不需要就改 `false` 或加 `--no-browser`。
- `config/settings.json`（实例 0）与 `config/settings.<vm>.json`（其他实例）是本地运行配置，首次启动时由 `config/settings.example.json` 复制生成，**已被 `.gitignore` 忽略**，不要提交。
- `logs/` 下会生成 `consent.json`、`launcher-state.json`、`server.vm<vm>.log` 等；`launcher-state.json` 含本次启动生成的高熵 `apiToken`，**不要外传**。

命令行参数（写在动作之后，可覆盖配置）：`start | stop | check`，以及 `--instances 0,1`、`--mumu-dir <路径>`、`--no-start-emulator`、`--no-prepare`、`--no-browser`、`--accept-disclaimer`。

## 5. 启动、确认与停止

首次 `start` 会显示使用前确认；交互终端要求输入 `AGREE`，非交互场景必须显式传 `--accept-disclaimer` 才会把确认写入 `logs/consent.json`（条款版本 `2026-12-23-source-1`）。Agent 只有在已向你展示并取得同意后才能带该参数。

```powershell
# 交互式（等同双击 启动校园跑.cmd）
.\启动校园跑.cmd

# 非交互/自动化风格（示例）
.\app\runtime\node\node.exe .\launcher\campus.js start --mumu-dir "E:\MUMU\MuMuPlayer\nx_main" --instances 0 --accept-disclaimer --no-browser

# 查看就绪状态（不打印令牌）
$s = Get-Content .\logs\launcher-state.json -Raw | ConvertFrom-Json
Invoke-RestMethod -Uri "http://127.0.0.1:3000/api/instances" -Headers @{ "X-Campus-Token" = $s.apiToken } | ConvertTo-Json -Depth 5

# 停止（只停启动器记录且在监听的那些服务进程，保留设置、日志、账号快照）
.\停止校园跑.cmd
```

`start` 流程：自检运行库 → 找 MuMu → 对每个实例 `adb connect 127.0.0.1:<16384+32*vm>`，离线则调 `mumu-cli launch` 并等待 → 设备准备 → 用内置 Node 拉起 `app/server.js`（仅监听 `127.0.0.1:3000+vm`，随机 API 令牌）→ 等待 `/api/instances` 返回 200。任一步失败会杀掉本次已拉起的服务并回滚，不会动原有模拟器镜像。就绪后控制面板地址形如 `http://127.0.0.1:3000/`，令牌在浏览器 URL 的 `#token=…` fragment 中（前端读取后即从地址栏清除）。

`诊断环境.cmd` 等价于 `check` 并暂停；`stop` 也可以手动执行 `.\app\runtime\node\node.exe .\launcher\campus.js stop`。

## 6. Agent 验收清单

1. `git status --short` 除忽略项外应无多余改动；`app/runtime`、`logs/`、`config/settings*.json` 不应出现在待提交列表。
2. `scripts/bootstrap.ps1` 退出码 0，末行出现 `runtime check OK: Node v24.22.1, python=3.12.10 frida=16.7.19`；再跑一次应输出 `already installed and verified`。
3. `app/runtime/runtime-manifest.json` 存在，版本与 §3 表一致。
4. `launcher/campus.js check --mumu-dir <路径>` 退出码 0，输出 `运行库自检通过: node v24.22.1, python=3.12.10 frida=16.7.19` 与 `MuMu 目录: …`。
5. 需要实际启动时：`logs/server.vm0.log` 有监听记录；`/api/instances` 返回 200；结束后 `stop` 退出码 0。

## 7. 排错

| 现象 | 处理 |
|---|---|
| `未找到 mumu-cli.exe。请安装 MuMu Player 12，或在 config/campusrun.json 中把 mumuDir 设为 nx_main 路径` | 安装 MuMu Player 12 并创建实例；或把 `<MuMu>\MuMuPlayer\nx_main` 写入 `config/campusrun.json` 的 `mumuDir` / 传 `--mumu-dir` / 设 `CAMPUS_MUMU_DIR`。 |
| `Offline cache is missing or invalid: …` 或 `cache entry has the wrong size or SHA-256; discarding …` | 去掉 `-Offline` 联网下载；或把五个固定文件名的官方归档放进 `-CacheDir`；不要手改缓存文件。 |
| 下载多次失败 | 重跑同一命令会从 `.part` 续传；检查能否访问对应官方域名或换网络。已有完好缓存不会被破坏。 |
| `Runtime payload check failed …` / `Node self-test failed` / `Python/Frida self-test failed` | 运行时被改动或解压不完整：`bootstrap.ps1 -Force` 重建（旧目录保留在 `app\.runtime-backup`）。 |
| `部署包缺少文件: …` | 仓库不完整或 `app/runtime` 未装配：重新 clone 或运行 `bootstrap.ps1`。 |
| `当前不是交互终端。…可用 --accept-disclaimer 表示确认` / 退出码 3 | 先阅读风险告知并取得同意，再带 `--accept-disclaimer` 或改在交互终端输入 `AGREE`。 |
| `端口 3000 已被其他程序占用` / `服务未在端口 3000 就绪` | 看 `logs/server.vm0.log`；用 `停止校园跑.cmd` 或换实例，确认 3000、16384、27042 没有被其他工具占用。 |
| 设备准备失败（adb root、frida-server 未响应、启动超时） | 确认是已初始化的 MuMu Player 12 安卓实例、虚拟化已开、实例号正确；脚本不会替你点模拟器里的确认框。不要用本工具操作非你本人的真机或实例。 |

## 8. 回滚 / 清理

- 停止服务：`.\停止校园跑.cmd`。
- 只撤运行时：删除 `app\runtime`（git 忽略，可随时用 `bootstrap.ps1` 从官方源重建）；若上一次 `-Force` 留下了 `app\.runtime-backup`，可删掉当前的 `app\runtime` 后把备份改名回 `app\runtime`。
- 清理本地状态：`logs/`、`config/settings.json`、`config/settings.<vm>.json`、`%LOCALAPPDATA%\CampusRunDeploy\cache` 均为本机生成，可按需删除；它们不影响仓库代码。
- 模拟器内的改动（`adb root`、系统设置、`/data/local/tmp/frida-server`、已登录的华为运动健康账号）由 `prepareDevice`/你自行安装造成，回滚方式是在 MuMu 中重置或删除该实例；脚本不自动重置模拟器。

## 9. 第三方组件与许可

仓库不提交、不再分发任何第三方二进制或专有 APK；`bootstrap.ps1` 只是按上表从官方地址下载并校验。Node.js 为 MIT；CPython 为 PSF License；Frida 为 wxWindows Library Licence 3.1；Android SDK Platform-Tools 为 Apache-2.0（随附 NOTICE）；MuMu 与华为运动健康归各自权利人。详见 [`docs/THIRD_PARTY_NOTICES.md`](docs/THIRD_PARTY_NOTICES.md)。本仓库自身源码沿用上游 MIT（见 [`LICENSE`](LICENSE)）。

## 10. 已验证范围（2026-12-25）

在 Windows 10（10.0.26300）、PowerShell 5.1 上以五个官方归档的校验和缓存做过：

- 离线装配到一个新建的仓库副本（无 `app/runtime`）→ 退出码 0，`runtime check OK: Node v24.22.1, python=3.12.10 frida=16.7.19`；
- 重复运行 → `already installed and verified` 并跳过；
- `-Force` 重建 → 旧运行目录保留为 `app\.runtime-backup`，新目录校验通过；
- 篡改缓存中的 `python-3.12.10-embed-amd64.zip` 一个字节 → 被识别并删除，`-Offline` 下拒绝安装，原有 `app/runtime` 仍校验通过；
- `launcher/campus.js check --mumu-dir <本机 nx_main>` → 退出码 0，两条自检输出如上。

未在此验证中执行 `start`（不拉起模拟器、不触碰任何真实账号），也未把 MuMu Player 12 与华为运动健康 APK 的安装自动化；这两项由使用者在本机自备完成。
