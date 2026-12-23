# 第三方组件与商标说明

本仓库是 source-only 发布，**不包含、也不再分发**以下第三方软件或二进制载荷：

| 名称/生态 | 说明 |
|---|---|
| Node.js | 运行 `app/server.js` 与 `launcher/campus.js` 的运行时；本仓库不包含 `node.exe` 或其许可证目录。 |
| CPython / pip 包 | Python 辅助脚本及 Frida 绑定所需解释器/包；本仓库不包含 `app/runtime/python`。 |
| Frida / `frida-server` | 动态插桩工具与 Android 侧运行文件；本仓库不包含其二进制，相关名称/代码归 Frida 项目及其贡献者。 |
| Android SDK Platform-Tools / adb | 本地调试工具；不由本仓库分发，归 Android Open Source Project 及其许可方。 |
| MuMu 模拟器 | 第三方模拟器及其附带的自动化/ADB 工具；不随本仓库分发，使用受其许可与条款约束。 |
| 华为运动健康 / 华为 / 网易 / 超星等 | 第三方应用、平台、商标或服务；与本项目无合作、授权或认可关系。本仓库不包含 APK、账号数据、签名材料或其专有组件。 |
| Leaflet | 原便携目录中的静态资源在本仓库整理时已确认未被前端引用，因而未纳入发布；如将来重新引入，应同时附带其 BSD-2-Clause 许可证及版权声明。 |

## 参考来源

- 上游开源项目：[Yiyu-cc/campus-run-simulator](https://github.com/Yiyu-cc/campus-run-simulator)，MIT License，Copyright (c) 2026 Yiyu-cc；完整文本保存在 `app/LICENSE` 与根目录 `LICENSE`。
- 本仓库的本地修改与原便携实验中的结构调整由发布者自行整理；对上游及其贡献者、第三方权利人的权利不作任何削减或替代。

如果你自行装配运行时或安装第三方软件，请从合法渠道取得并遵守对应许可证、服务条款、隐私政策与所在地法律。本文件不构成对任何第三方组件再分发权的许可或保证。
