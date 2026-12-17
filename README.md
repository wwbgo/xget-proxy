# xget-proxy

基于 [xixu-me/xget](https://github.com/xixu-me/xget) 节点的本地透明代理程序（Rust 单二进制），让 `git`、`curl`、`pip`、`npm`、`cargo` 等第三方程序**无感知**访问 GitHub 及其他 Xget 加速平台（无需修改原始 URL）。

## 核心特性

- **双模合一，核心复用**：
  - **模式 A（默认，无需管理员权限）**：选择性 MITM HTTP/HTTPS 正向代理（默认 `127.0.0.1:17890`，避开常见 `7897` 端口）。仅对命中的 Xget 域名解密并改写路径转发；**非目标域名不解密 TLS，直接 TCP 透传**（可配置链式转交 `passthrough_proxy`）。同时内置 `/proxy.pac`、`/ca.crt`、`/ca.crl`、`/_xget/status`。
  - **模式 B（`--hosts`，需管理员权限）**：自动维护系统 `hosts`，本地监听回环地址的 `443/80` 端口（Windows 默认 `127.0.0.2`，macOS 默认 `127.0.0.1`），按 TLS **SNI** 动态签发证书并转发到 Xget，退出（`Ctrl+C`）时自动还原 `hosts` 并刷新 DNS 缓存。**连 `HTTPS_PROXY` 都无需配置**，对不认代理环境变量的第三方程序也彻底无感知。
- **完整 Xget 路由目录**：内置对齐 `xixu-me/xget` 的全部平台规则（含 `github.com` -> `/gh/...`、`raw.githubusercontent.com` -> `/gh/<owner>/<repo>/raw/...`、`gist.github.com` -> `/gist/...`、`crates.io`、`pypi.org`、`registry.npmjs.org`、`huggingface.co` 等），支持按平台启停与自定义规则。
- **应对公共节点 429 限流**：内置并发控制（`max_concurrency`）、最小请求间隔节流（`min_interval_ms`）、`429/502/503/504` 指数退避与 `Retry-After` 重试（支持缓冲 ≤ 1MiB 的 `git-upload-pack` POST 请求以便重试）、多节点自动故障切换。
- **桌面配置窗口 + 右下角系统托盘**：提供开箱即用的 `xget-proxy-gui.exe`（无黑框，双开/点击关闭自动最小化到托盘），内置状态绿/灰/红指示点、一键启停代理、一键切换 Windows 系统代理（PAC）、一键安装 Root CA、节点/平台可视化配置与 URL 改写测试。
- **手动启动 + 状态记忆**：程序启动只打开配置窗口和托盘，不会自动开启代理；点击“启动代理”或托盘菜单后，程序记住上次开启状态并在下次界面中提示。代理仍需用户明确点击启动。
- **内置 CA 管理**：一键生成并导入 Windows 受信任根证书库（`xget-proxy ca install`，默认当前用户库无需管理员权限）。

## macOS（Apple Silicon）

目标平台为 Apple Silicon（`aarch64-apple-darwin`），不提供 Intel 构建。从 [GitHub Releases](https://github.com/wwbgo/xget-proxy/releases/latest) 下载所需文件：

- **桌面版**：双击 `xget-proxy-<版本>-macos-arm64.dmg`，将 `xget-proxy.app` 拖到磁盘映像里的「应用程序」快捷方式，再从「应用程序」打开。关闭窗口不停止代理；从菜单栏退出会先清理托管设置。应用未做 Apple 公证，首次打开可能被 Gatekeeper 拦截；核验来源后，可在「系统设置 → 隐私与安全性」里为该应用选择「仍要打开」，无需关闭 Gatekeeper。
- **命令行版**：解压 `xget-proxy-<版本>-macos-arm64-cli.tar.gz`，进入解压后的目录运行 `./xget-proxy`。安装桌面版不会将 CLI 加入 `PATH`。
- **校验**：也可下载 `SHA256SUMS-macos-arm64.txt`。两个文件都下载时，在下载目录运行 `shasum -a 256 -c SHA256SUMS-macos-arm64.txt`；只下载一个时，运行 `shasum -a 256 文件名`，与校验清单中的对应值比较。
- **正向代理**：运行 `./xget-proxy`，设置 `export HTTPS_PROXY=http://127.0.0.1:17890 http_proxy=http://127.0.0.1:17890`，或启动桌面版代理后开启系统 PAC。PAC 应用于当前位置下已启用的网络服务；手动代理不变，停机时只恢复仍由应用接管的 PAC。若切换了网络位置，请先切回原位置再重试停止。
- **Root CA**：在桌面版安装证书，或运行 `./xget-proxy ca install` 将证书添加到用户登录钥匙串并设为信任，按系统提示授权。显式加 `--machine` 操作系统钥匙串。卸载时执行 `./xget-proxy ca uninstall`（系统钥匙串同样加 `--machine`）；使用自带 CA 包的工具参见 `./xget-proxy ca env`。轮换前先退出代理和桌面版，再从所有已安装的钥匙串卸载旧 CA，最后运行 `./xget-proxy ca init --force`。
- **透明代理**：运行 `./xget-proxy --hosts` 或在桌面版启用透明模式，按提示授权修改 `/etc/hosts`。默认使用 `127.0.0.1:80/443`；端口须空闲。普通启动不需要用 `sudo`。同一 hosts 文件只允许一个实例接管；强制退出后，确认没有其他实例在使用透明模式，再运行 `./xget-proxy hosts clean` 清理残留条目，并在“系统设置 → 网络 → 当前服务 → 详细信息 → 代理”中检查是否残留指向本机的 PAC。
- **从源码构建**：在 Apple Silicon Mac 上运行 `bash scripts/package-macos.sh`，产物位于 `target/release-macos`。实机验收应覆盖 Finder 首次启动、CA 安装/卸载、PAC 恢复及 hosts 清理，并在各授权提示取消一次，确认旧设置不被覆盖。

## Ubuntu Desktop（GNOME，x86-64）

目标为 Ubuntu Desktop 24.04 LTS 及更新的 GNOME 桌面版。暂不支持 KDE、其他发行版或 ARM Linux。Ubuntu 产物会在对应版本通过发布验证后出现在 GitHub Releases。

- **安装**：下载 `xget-proxy-<版本>-ubuntu-amd64.deb`，运行 `sudo apt install ./xget-proxy-<版本>-ubuntu-amd64.deb`，然后从应用菜单打开 xget-proxy，或运行 `xget-proxy-gui`。无托盘宿主时仍可使用配置窗口；关闭窗口会先清理代理设置。不要用 `sudo` 启动应用本身。
- **便携版**：解压 `xget-proxy-<版本>-linux-amd64.tar.gz`，运行 `./xget-proxy` 或 `./xget-proxy-gui`。需要 GTK 3、WebKitGTK 4.1、Ayatana AppIndicator、libxdo 和 GNOME 运行工具；Ubuntu 软件包名见压缩包内的 `RUNTIME-DEPENDENCIES.txt`。如需复制到剪贴板，安装 `wl-clipboard`、`xclip` 或 `xsel`。
- **校验**：下载两个产物和校验清单后运行 `sha256sum --check SHA256SUMS-linux-amd64.txt`；若只下载一个产物，将该文件的摘要与清单中的对应项比较。
- **PAC**：先启动正向代理，再在界面启用系统 PAC。应用只修改当前 GNOME 会话的代理模式和 PAC URL。检测到其他程序改动这两项时，应用会停止写入；按界面提示恢复到接管前或应用写入的设置，再重试清理。GNOME 的设置接口不支持原子比较并写入，请避免在接管或清理过程中同时调整系统代理。
- **Root CA**：`xget-proxy ca install` 仅使用可识别且可写的 p11-kit 用户信任库；Ubuntu 未配置该信任库时，运行 `xget-proxy ca env`，按客户端配置证书。安装 .deb 后也可显式运行 `xget-proxy ca install --machine` 并授权加入系统信任库；卸载使用相同范围的 `xget-proxy ca uninstall [--machine]`。并非所有浏览器或工具都会使用系统证书包。
- **透明模式**：安装 .deb 后用 `xget-proxy --hosts`，默认绑定 `127.0.0.1:80/443`。需要时按提示授权绑定低端口及修改 `/etc/hosts`。拒绝授权不会覆盖 hosts。正常退出、SIGINT 或 SIGTERM 会尝试先还原 hosts；失败时代理继续运行，修复后可重试。自定义 hosts 文件不走提权助手。
- **卸载**：先停止代理、清理托管 PAC 和 hosts，并卸载已信任的证书，再运行 `sudo apt remove xget-proxy`。包的安装和卸载不会替用户改动信任库、hosts 或用户配置。
- **源码构建**：安装 `pkg-config libgtk-3-dev libwebkit2gtk-4.1-dev libayatana-appindicator3-dev libxdo-dev gsettings-desktop-schemas desktop-file-utils`，使用 Rust 1.99.0 运行 `bash scripts/package-linux.sh`。

## Windows 快速开始

### 1. 安装

从 [GitHub Releases](https://github.com/wwbgo/xget-proxy/releases/latest) 下载 `xget-proxy-<版本>-win-x64-setup.exe`。安装包包含桌面版和命令行版，默认安装到 `%LOCALAPPDATA%\Programs\xget-proxy`。从开始菜单打开 `xget-proxy`。桌面版需要 Microsoft Edge WebView2 Runtime。

同一发行版附有 `SHA256SUMS.txt`。可用 PowerShell 的 `Get-FileHash -Algorithm SHA256` 核对安装包。

#### 从源码编译

```powershell
cargo build --release --locked
# 桌面版（推荐日常使用，无命令行黑框）：target\release\xget-proxy-gui.exe
# 命令行版：target\release\xget-proxy.exe
```

### 桌面版（最简单用法）

安装后从开始菜单打开 `xget-proxy`。自行编译时，运行 `target\release\xget-proxy-gui.exe`，或使用 `xget-proxy gui`，可加 `--minimized` 直接进入托盘。桌面版启动时会请求 Windows UAC 授权。

- **右下角托盘图标**：绿点=运行中、灰点=已停止、红点=异常；**左键单击**显示/隐藏配置窗口，**右键菜单**支持启停/重启代理、开关 Windows 系统代理（PAC，退出时自动还原）、复制 PowerShell 代理命令、一键安装 Root CA、打开配置文件/数据目录、退出程序。
- **桌面配置窗口**：关闭窗口（`×`）默认隐藏到右下角托盘继续后台运行；界面支持查看实时请求统计、编辑 Xget 节点与限流参数、勾选加速平台、一键开启 PAC / 安装证书、测试 URL 改写。

Windows 系统 PAC 需要正向代理运行。停止或从托盘退出时，程序恢复自己接管的 PAC，并保留其他软件后来写入的设置。若 Windows 拒绝恢复，界面会显示错误并保留代理供重试。强制结束进程后，可在 Windows「网络和 Internet → 代理」中检查并恢复自动配置脚本。

Xget 路由仅支持匿名读取和 Git fetch/clone 所需的读取请求。携带 Cookie、访问令牌等凭据的请求会在本地拒绝。已登录的网页、私有仓库和 Git push 请通过原站连接。

### 2. 一次性安装本地 Root CA

```powershell
.\target\release\xget-proxy.exe ca install
```

Git for Windows 可在单次命令中用 `git -c http.sslBackend=schannel` 使用 Windows 根证书库。请先安装本地 Root CA，保留默认吊销检查。

对于自带 CA 包的 CLI（Node.js / Python / OpenSSL），可运行 `xget-proxy ca env` 查看一键环境变量配置。

### 3. 启动代理

#### 模式 A：选择性 MITM 正向代理（默认，无需管理员权限）

```powershell
.\target\release\xget-proxy.exe
```

测试（第三方程序继续使用原始 GitHub URL，完全无感知）：

```powershell
$env:HTTPS_PROXY = "http://127.0.0.1:17890"
curl.exe -fsS https://raw.githubusercontent.com/xixu-me/xget/main/package.json
git -c http.sslBackend=schannel clone --depth 1 https://github.com/xixu-me/xget.git
```

如果使用 Schannel 的 `curl.exe` 仅因吊销服务不可达而失败，可对该次请求加 `--ssl-revoke-best-effort`。该选项仍会拒绝已知被吊销的证书。

系统代理/浏览器可直接配置 PAC 地址：`http://127.0.0.1:17890/proxy.pac`（仅 Xget 域名走代理，其余直连）。

#### 模式 B：Hosts + 443 SNI 透明代理（彻底免配代理环境变量）

以**管理员身份**打开终端运行：

```powershell
# 同时启用模式 A + 模式 B
.\target\release\xget-proxy.exe --hosts

# 或仅启用模式 B
.\target\release\xget-proxy.exe --hosts-only
```

启动后无需设置 `HTTPS_PROXY`，直接运行 `git clone https://github.com/...` 或 `curl https://raw.githubusercontent.com/...` 即可透明加速。桌面版遇到 `hosts` 恢复失败时会保留监听器，解除占用或恢复权限后可重试停止。命令行版按 `Ctrl+C` 退出时会清理 `hosts`，失败时返回错误。遇到清理失败或进程被强制关闭时，可以运行：

```powershell
.\target\release\xget-proxy.exe hosts clean
```

## 常用子命令

```powershell
xget-proxy gui [--minimized]        # 启动桌面配置窗口与右下角系统托盘图标
xget-proxy config init              # 生成带注释的 xget-proxy.toml 配置文件
xget-proxy platforms                # 查看所有内置 Xget 平台及启用状态
xget-proxy rewrite <URL>            # 测试 URL 改写结果
xget-proxy ca status                # 查看本地 Root CA 状态与指纹
xget-proxy ca env                   # 输出 Git/Node/Python/PowerShell 配置提示
xget-proxy ca uninstall             # 从 Windows 证书库卸载本地 Root CA
xget-proxy hosts status             # 查看当前 hosts 中的托管条目
xget-proxy hosts clean              # 清理 hosts 中的托管条目
```

## 替换自建 Xget 节点（强烈推荐）

公共节点 `https://xget.xi-xu.me` 有较严格的 Cloudflare 429 限流。建议按 [xixu-me/xget](https://github.com/xixu-me/xget) 部署自己的 Cloudflare Workers 节点后，在 `xget-proxy.toml` 中配置：

```toml
[xget]
nodes = [
    "https://your-own-xget.workers.dev",
    "https://xget.xi-xu.me",
]
max_concurrency = 8
min_interval_ms = 0
```

## 构建和发布安装包

本地安装 Inno Setup 并将 `ISCC.exe` 加入 `PATH` 后，运行 `pwsh -File scripts/package-windows.ps1`。产物位于 `target/release-installer`。

推送与 `Cargo.toml` 版本一致的 `v<版本>` 标签后，GitHub Actions 会分别测试并构建 Windows x64 安装包、macOS Apple Silicon 桌面 DMG 和 CLI 压缩包，以及 Ubuntu amd64 .deb 和便携包，通过验证后将产物和各平台的 SHA-256 校验文件一起发布。
