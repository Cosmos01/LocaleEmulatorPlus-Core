# LocaleEmulatorPlus-Core

[中文](#中文) | [English](#english)

## 中文

### 本分支新增核心能力（Fork 增强版）

在原版双架构（x86 + x64）区域模拟核心的基础上，本 Fork 扩展了 `LEPB` v5（1240 字节）与运行时环境结构 v2（1024 字节），新增以下内核/API Hook 能力（全支持跨架构子进程继承，且静态导入表仍保持仅依赖 `ntdll.dll`）：

- **存档目录重定向与惰性目录创建**（`SaveDirHook` / `SaveDirMigration`）：拦截 Shell32 / `Windows.Storage` 已知文件夹与 Shell Folders 注册表，支持按需创建目录及显卡驱动/系统缓存（`NVIDIA`、`Intel`、`AMD`、`D3DSCache`、`Microsoft`、`Temp` 等）透明回弹真实 C 盘。
- **旧存档按需自动迁移与乱码转正**（`SaveDirMigration`）：通过 `HookPort` 监听 `NtCreateFile` / `NtOpenFile` / `NtQueryAttributesFile` / `NtQueryFullAttributesFile`，支持复制/移动双模式、同社团兄弟游戏隔离、防删档复活，以及未转区产生的 Shift-JIS 乱码路径/文件名双向无损还原。
- **伪造进程时间**（`FakeTimeHook`）：偏移走时模式伪造本地/系统时间，跨架构子进程继承。
- **禁用全屏与切分辨率**（`FullscreenHook` / `User32Hook`）：拦截 Win32 `ChangeDisplaySettingsA/W/ExA/W`、Direct3D 9、DirectDraw 与 DXGI 独占全屏切换。
- **单进程网络代理**（`ProxyHook`）：懒加载 Hook `ws2_32.dll`（`connect` / `WSAConnect` + `198.18.x.y` Fake-IP 远程域名解析，兼容阻塞/非阻塞 Socket，自动放行回环与局域网）、`winhttp.dll` 与 `wininet.dll`，支持 SOCKS5 与 HTTP CONNECT。
- **运行时注册表写入捕获**（`RegWriteTracker`）：通过 `HookPort` 监听 `NtSetValueKey`，无感记录游戏写入的非系统业务注册表项（自动过滤系统/驱动/解码器/输入法/覆盖层键），供前端一键备份免安装游戏的注册表存档。

---

本仓库存放 LocaleEmulatorPlus 的原生核心，负责创建目标进程、注入和区域环境模拟。对应的增强版 GUI、CLI 与右键菜单扩展在 [Cosmos01/LocaleEmulatorPlus](https://github.com/Cosmos01/LocaleEmulatorPlus)（上游：[julixian/LocaleEmulatorPlus](https://github.com/julixian/LocaleEmulatorPlus)）维护。

如果你不是开发者，而是普通用户，请前往 GUI 仓库下载发行版，不需要直接使用本 Core 仓库。

实现原理和维护说明请看 [MAINTAINING.md](MAINTAINING.md)。
Windows 上使用 Python 3.10+ 构建：`python build.py all --no-deploy`。

第三方原生调用可直接使用或复制 [LocaleEmulatorPlus.ixx](include/LocaleEmulatorPlus.ixx) 中的独立声明，参考[启动示例](examples/lep-launch.cpp)与 [ABI 说明](ai-docs/lepb-v4.md)。

本项目源自 [xupefei/Locale-Emulator-Core](https://github.com/xupefei/Locale-Emulator-Core)，采用 [GNU GPL v3](LICENSE.txt) 许可证发布。

## English

### Fork Core Additions

Extending the native x86 + x64 locale-emulation core (`LEPB` v5: 1240 bytes, runtime environment v2: 1024 bytes; static imports remain strictly `ntdll.dll`-only), this fork adds:

- **Save Directory Redirection & Lazy Creation** (`SaveDirHook` / `SaveDirMigration`): Hooks Shell32 / `Windows.Storage` known-folder APIs and Shell Folders registry paths, creating save subdirectories lazily on write and bouncing GPU/system caches (`NVIDIA`, `Intel`, `AMD`, `D3DSCache`, `Microsoft`, `Temp`, etc.) transparently back to the real host path.
- **On-Demand Old-Save Migration & Mojibake Restoration** (`SaveDirMigration`): Hooks `NtCreateFile` / `NtOpenFile` / `NtQueryAttributesFile` / `NtQueryFullAttributesFile` via `HookPort` for copy/move migration with sibling-game isolation, anti-resurrection tracking, and lossless Shift-JIS garbled path/filename restoration.
- **Per-App Fake Time** (`FakeTimeHook`): Ticking offset-based time spoofing inherited by x86/x64 child processes.
- **Disable Fullscreen Mode** (`FullscreenHook` / `User32Hook`): Blocks Win32 `ChangeDisplaySettingsA/W/ExA/W`, Direct3D 9, DirectDraw, and DXGI exclusive fullscreen / resolution switches.
- **Per-Process Network Proxy** (`ProxyHook`): Lazy-loaded hooks for `ws2_32.dll` (SOCKS5 & HTTP CONNECT with `198.18.x.y` Fake-IP remote DNS, blocking & non-blocking sockets, loopback/LAN bypass), `winhttp.dll`, and `wininet.dll`.
- **Runtime Registry Write Tracker** (`RegWriteTracker`): Lightweight `NtSetValueKey` filter recording non-system registry keys written by games (filtering out OS, driver, codec, IME, and overlay noise) for portable game registry save backup.

---

This repository contains LocaleEmulatorPlus's native core for process creation, injection, and locale emulation. The matching GUI, CLI, and shell extension fork is maintained at [Cosmos01/LocaleEmulatorPlus](https://github.com/Cosmos01/LocaleEmulatorPlus) (upstream: [julixian/LocaleEmulatorPlus](https://github.com/julixian/LocaleEmulatorPlus)).

If you are an end user rather than a developer, download releases from the GUI repository instead of using this core repository directly.

For implementation notes and maintenance details, see [MAINTAINING.md](MAINTAINING.md).
Build with Python 3.10+ on Windows: `python build.py all --no-deploy`.

Third-party native callers can use the standalone declarations in [LocaleEmulatorPlus.ixx](include/LocaleEmulatorPlus.ixx), with a [launch example](examples/lep-launch.cpp) and [ABI notes](ai-docs/lepb-v4.md).

Derived from [xupefei/Locale-Emulator-Core](https://github.com/xupefei/Locale-Emulator-Core) and licensed under the [GNU GPL v3](LICENSE.txt).
