# Campus Run Simulator · 源码研究与本地自动化实验

> **重要：非官方项目，仅限合法授权的研究与测试。**
>
> 本项目能够模拟位置、改动运动与健康相关数据、调整日期以及切换账号状态。它**不得**用于代跑、伪造或提交体测/体育成绩/出勤记录、规避学校考核或平台风控、或访问不属于你的设备与账号。使用前请完整阅读 [`DISCLAIMER.md`](DISCLAIMER.md)（风险告知与责任限制）及 [`ACCEPTABLE_USE.md`](ACCEPTABLE_USE.md)。继续使用即表示你理解并自行承担全部技术与合规风险。

## 这是什么

这是一个围绕校园跑类 App、MuMu 模拟器与本地 Android 调试的**本地控制面板源码归档**。本项目在 [Yiyu-cc/campus-run-simulator](https://github.com/Yiyu-cc/campus-run-simulator)（MIT License，Copyright (c) 2026 Yiyu-cc）的开源工作及本地便携实验改动基础上整理而来，属于独立修改版，与上游作者、华为、网易、MuMu、超星或任何学校均无隶属、合作、授权或背书关系。

当前仓库的定位是**可审计的源码 + 一键运行时装配脚本**：仓库本身仍不提交任何第三方二进制，但 `scripts/bootstrap.ps1` 会从官方地址下载固定版本、校验 SHA-256 并装好 `app/runtime`：

- **不包含** Node.js、CPython、Frida/`frida-server`、ADB、模拟器、华为运动健康 APK、签名材料、账号数据库或任何真实设备数据；
- **不包含** 原部署包中的 `app/runtime`、`logs`、`__pycache__` 或个人路径配置；
- 主要代码按本地便携目录布局组织；`scripts/bootstrap.ps1` 按固定版本与哈希装配 `app/runtime`（Node `24.22.1`、CPython `3.12.10` + Frida `16.7.19`、Platform-Tools `37.0.3` 的 adb、`frida-server 16.7.19`），**不含 MuMu 模拟器与华为运动健康 APK**，这两项需自备；
- 重点是留存研究实现、风险边界与相对原便携版的本地安全加固，便于代码审查和问题复现。

**给 AI agent 的完整部署教程见 [`AGENT_DEPLOY.md`](AGENT_DEPLOY.md)**（前置条件、一键命令、参数、验收清单、排错与回滚）。

## 相对便携实验版的主要整理

- **免责与可接受使用文件**：保留中文、英文风险告知，补充可接受使用边界、安全报告方式与不随附第三方二进制的说明。
- **保留原 MIT 许可与署名**：完整保留上游版权文本；本次仅对本地修改与整理部分作说明，不要求删除上游许可。
- **本地 HTTP API 加固**：
  - 绑定回环地址，增加 `Host`/`Origin`/预检头校验与防御性响应头；
  - `/api/*` 与 `/events` 增加高熵 `X-Campus-Token` 鉴权；
  - 启动器生成令牌并通过 URL fragment 交给页面，前端读取后立即清除地址栏片段，请求通过自定义请求头发送令牌；
  - 不再使用通配 `Access-Control-Allow-Origin: *`；
  - API 写请求仅接受 JSON 内容类型。
- **首次运行风险确认**：`launcher/campus.js start` 在交互终端要求输入 `AGREE`；非交互场景必须显式传入 `--accept-disclaimer` 才会留下确认记录。该确认不取代用户自行取得合法授权。
- **清理不相关静态依赖**：源码前端没有引用 Leaflet，已从发布暂存中移除对应 vendor 资源，避免不必要的第三方再分发说明。
- **位置默认值**：源码与示例配置内置 GCJ-02 起跑坐标，供默认操场路线开箱即用；如不使用该位置，请在设置页或本地 `config/settings.json` 中替换为有权使用的测试坐标。

## 目录

```text
.
├─ app/
│  ├─ LICENSE                 # 原项目 MIT 文本（Copyright (c) 2026 Yiyu-cc）
│  ├─ package.json
│  ├─ server.js               # 本地 HTTP 控制面与设备/模拟器编排
│  ├─ public/index.html       # 本地控制面板
│  └─ lib/                    # Python/Frida 实验脚本
├─ launcher/campus.js         # 依赖检查、首次确认与本地服务启动器
├─ scripts/bootstrap.ps1      # 从官方源下载固定版本运行时并校验装配到 app/runtime
├─ scripts/runtime_lzma.py    # 解压 frida-server .xz 的标准库脚本
├─ tools/                     # 账号快照与日缓存相关辅助脚本
├─ config/                    # 示例/默认配置（不含真实凭据）
├─ docs/THIRD_PARTY_NOTICES.md
├─ AGENT_DEPLOY.md            # 给 agent/使用者的部署与验收教程
├─ DISCLAIMER.md              # 中文风险告知、无担保、责任限制与赔偿
├─ DISCLAIMER.en.md           # 英文参考译本，以中文为准
├─ ACCEPTABLE_USE.md          # 简明的允许/禁止用途
├─ SECURITY.md
├─ LICENSE                    # 与 app/LICENSE 相同的 MIT 文本副本
└─ 启动/停止/诊断 .cmd        # 供自行装配的便携运行时布局使用
```

## 部署与使用

1. 先阅读 [`DISCLAIMER.md`](DISCLAIMER.md)、[`ACCEPTABLE_USE.md`](ACCEPTABLE_USE.md) 与 [`SECURITY.md`](SECURITY.md)，并完整阅读 [`AGENT_DEPLOY.md`](AGENT_DEPLOY.md)。
2. 只在你有权控制的隔离测试设备、模拟器、账号与数据上准备环境。自备并安装 MuMu Player 12（已创建安卓实例）与从合法渠道取得的华为运动健康 APK；本项目不提供模拟器、APK 或绕过授权的方法。
3. 在仓库根目录装配运行时并做只读自检（需要 Windows 10/11 x64、PowerShell 5.1+ 与系统 `curl.exe`；也可用 `-Offline -CacheDir <目录>` 从已校验缓存离线装配）：

   ```powershell
   powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\bootstrap.ps1
   .\app\runtime\node\node.exe .\launcher\campus.js check --mumu-dir "D:\MUMU\MuMuPlayer\nx_main"
   ```

   通过时输出 `运行库自检通过: node v24.22.1, python=3.12.10 frida=16.7.19` 与 `MuMu 目录: …`。`--mumu-dir` 按你的安装位置替换（也可在 `config/campusrun.json` 设置 `mumuDir`）。
4. 首次启动用 `.\启动校园跑.cmd`（或 `.\app\runtime\node\node.exe .\launcher\campus.js start …`）：交互终端输入 `AGREE`，非交互场景需显式 `--accept-disclaimer`；停止用 `.\停止校园跑.cmd`。首次确认仅验证你已知悉风险，不代表项目方作出合法性判断或替你取得授权。
5. 不要把 `app/runtime`、真实账号数据、数据库、密钥、日志或第三方 APK 提交到 Git；`runtime-manifest.json`、缓存、回滚与排错见 [`AGENT_DEPLOY.md`](AGENT_DEPLOY.md)。

## 安全模型与已知边界

- 令牌用于隔离**本机回环 HTTP 控制面**与其他网页/本机用户进程，而不是远程多用户认证系统。能在同一会话读取你的文件或调试进程的恶意软件不在防护范围内。
- 启动器以 URL fragment 打开页面；不要把完整 bootstrap URL、`logs/consent.json` 之外的本地运行日志或 `settings.json` 发给他人。
- 账号快照（`acct_snap.py`）会打包应用数据与 KeyStore 相关文件，可能包含登录令牌、账号、健康和设备信息；仓库不包含也不应上传任何真实快照。
- `app/server.js` 可通过独立环境变量运行，但仓库推荐只把它作为被审计/加固的控制面组件；不要再加回 `Access-Control-Allow-Origin: *` 或把令牌放进查询串/日志。
- 仓库内验证覆盖：运行时离线装配/重复运行跳过/`-Force` 重建/缓存篡改拒绝，以及启动器 `check` 只读自检（见 [`AGENT_DEPLOY.md`](AGENT_DEPLOY.md) §10）。未在仓库内附带真实账号，也未自动验证模拟器内登录与平台端到端流程；具体设备路线、第三方应用兼容性与法律/校规风险由使用者自行核实。

## 许可与第三方

- 原项目及本仓库保留的源码按 [`LICENSE`](LICENSE)（MIT，Copyright (c) 2026 Yiyu-cc）提供；本修改版未改变上游许可。
- 运行环境中的 MuMu、Node.js、Python、Frida、ADB、华为运动健康及其他第三方名称/组件归各自权利人所有；它们不随本仓库分发，`scripts/bootstrap.ps1` 只在部署时从官方源下载固定版本并校验；除非其权利人另行书面允许，否则不要将第三方二进制或专有 APK 混入本仓库发布。详见 [`docs/THIRD_PARTY_NOTICES.md`](docs/THIRD_PARTY_NOTICES.md)。
- `DISCLAIMER.md` 的中文文本为风险告知文件；译文冲突时以中文为准。**任何声明都不能保证完全免责，也不排除依法不能排除的责任。**
