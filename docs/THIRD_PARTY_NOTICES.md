# 第三方组件与商标说明

本仓库不提交、不再分发以下第三方软件或二进制载荷。`scripts/bootstrap.ps1` 只在部署时从各官方来源下载下表固定版本的归档，按写死的 SHA-256 校验后解压到被 `.gitignore` 忽略的 `app/runtime/`；归档本身不进入仓库。安装后的 `app/runtime/licenses/`、`app/runtime/node/LICENSE`、`app/runtime/python/LICENSE.txt` 随附了对应许可证或 NOTICE 文本。

| 名称/生态 | 版本与来源 | 许可/归属 | 说明 |
|---|---|---|---|
| Node.js | `24.22.1` win-x64；`https://nodejs.org/dist/v24.22.1/node-v24.22.1-win-x64.zip`（37,748,064 字节，SHA-256 `d2046d28c2c3dcd211ac5145c0bf30e2047ef9dfb306693c8c6e2eccd8b95fa5`） | MIT，Copyright Node.js contributors | 运行 `app/server.js` 与 `launcher/campus.js`；部署时只取 `node.exe` 与 `LICENSE`。 |
| CPython | `3.12.10` embeddable amd64；`https://www.python.org/ftp/python/3.12.10/python-3.12.10-embed-amd64.zip`（11,133,606 字节，SHA-256 `4acbed6dd1c744b0376e3b1cf57ce906f9dc9e95e68824584c8099a63025a3c3`） | PSF License；Copyright Python Software Foundation | Python 辅助脚本的解释器；随附 `LICENSE.txt`。 |
| Frida（Python 绑定） | `16.7.19` cp37-abi3 win_amd64 wheel；`https://files.pythonhosted.org/packages/71/6d/aaa8ed547ffe79328e6f35dd1012a938b9b37e7be9985a84cf17518b1c32/frida-16.7.19-cp37-abi3-win_amd64.whl`（33,813,390 字节，SHA-256 `9b2e2c7754b97035784a879723ae2f42f1f63c0fed51924c40c021252ec9ac75`） | wxWindows Library Licence 3.1；Frida 项目及贡献者 | 脚本直接解包到 `app/runtime/python/Lib/site-packages`；随附 `licenses/Frida-COPYING.txt`。 |
| Frida `frida-server` | `16.7.19` android-x86_64；`https://github.com/frida/frida/releases/download/16.7.19/frida-server-16.7.19-android-x86_64.xz`（32,815,140 字节，SHA-256 `4bc938db27cbe1fec859e28f6bd34d269995a719de2f10e97e28c1bdcd9416c7`） | wxWindows Library Licence 3.1；Frida 项目及贡献者 | 部署时用内置 Python 的标准库 `lzma` 解压为 `app/runtime/frida/frida-server`，由启动器推送到 Android 实例。 |
| Android SDK Platform-Tools / adb | `37.0.3` win；`https://dl.google.com/android/repository/platform-tools_r37.0.3-win.zip`（8,188,601 字节，SHA-256 `89d108360a3bf2924d3bea837239edaccc22fd6ff5befd3787c4348a9fe4f09d`） | Apache-2.0，Android Open Source Project | 只取 `adb.exe`、`AdbWinApi.dll`、`AdbWinUsbApi.dll`；NOTICE 与 `source.properties` 存于 `app/runtime/licenses/`。 |
| MuMu 模拟器 | 用户自行安装的 MuMu Player 12（NX）；`mumu-cli.exe` 由启动器调用 | 网易/权利方所有，专有软件 | 不随本仓库分发、不由脚本下载；使用受其许可与条款约束。 |
| 华为运动健康 | 用户自行从合法渠道取得并安装的 APK | 华为/权利方所有 | 本仓库不包含 APK、账号数据、签名材料或其专有组件。 |
| 华为运动健康 / 华为 / 网易 / 超星等 | 第三方应用、平台、商标或服务；与本项目无合作、授权或认可关系。本仓库不包含 APK、账号数据、签名材料或其专有组件。 |
| Leaflet | 原便携目录中的静态资源在本仓库整理时已确认未被前端引用，因而未纳入发布；如将来重新引入，应同时附带其 BSD-2-Clause 许可证及版权声明。 |

## 参考来源

- 上游开源项目：[Yiyu-cc/campus-run-simulator](https://github.com/Yiyu-cc/campus-run-simulator)，MIT License，Copyright (c) 2026 Yiyu-cc；完整文本保存在 `app/LICENSE` 与根目录 `LICENSE`。
- 本仓库的本地修改与原便携实验中的结构调整由发布者自行整理；对上游及其贡献者、第三方权利人的权利不作任何削减或替代。

如果你自行装配运行时或安装第三方软件，请从合法渠道取得并遵守对应许可证、服务条款、隐私政策与所在地法律。本文件不构成对任何第三方组件再分发权的许可或保证。
