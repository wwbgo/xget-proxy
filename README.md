# xget-proxy

基于 [xixu-me/xget](https://github.com/xixu-me/xget) 节点的本地透明代理程序（Rust 单二进制），让 `git`、`curl`、`pip`、`npm`、`cargo` 等第三方程序**无感知**访问 GitHub 及其他 Xget 加速平台（无需修改原始 URL）。

## 核心特性

- **双模合一，核心复用**：
  - **模式 A（默认，无需管理员权限）**：选择性 MITM HTTP/HTTPS 正向代理（默认 `127.0.0.1:17890`，避开常见 `7897` 端口）。仅对命中的 Xget 域名解密并改写路径转发；**非目标域名不解密 TLS，直接 TCP 透传**（可配置链式转交 `passthrough_proxy`）。同时内置 `/proxy.pac`、`/ca.crt`、`/_xget/status`。
  - **模式 B（`--hosts`，需管理员权限）**：自动维护 Windows `hosts` 指向 `127.0.0.2`，本地监听 `127.0.0.2:443/80`，按 TLS **SNI** 动态签发证书并转发到 Xget，退出（`Ctrl+C`）时自动还原 `hosts` 并刷新 DNS 缓存。**连 `HTTPS_PROXY` 都无需配置**，对不认代理环境变量的第三方程序也彻底无感知。
- **完整 Xget 路由目录**：内置对齐 `xixu-me/xget` 的全部平台规则（含 `github.com` -> `/gh/...`、`raw.githubusercontent.com` -> `/gh/<owner>/<repo>/raw/...`、`gist.github.com` -> `/gist/...`、`crates.io`、`pypi.org`、`registry.npmjs.org`、`huggingface.co` 等），支持按平台启停与自定义规则。
- **应对公共节点 429 限流**：内置并发控制（`max_concurrency`）、最小请求间隔节流（`min_interval_ms`）、`429/502/503/504` 指数退避与 `Retry-After` 重试（支持缓冲 ≤ 1MiB 的 `git-upload-pack` POST 请求以便重试）、多节点自动故障切换。
- **桌面配置窗口 + 右下角系统托盘**：提供开箱即用的 `xget-proxy-gui.exe`（无黑框，双开/点击关闭自动最小化到托盘），内置状态绿/灰/红指示点、一键启停代理、一键切换 Windows 系统代理（PAC）、一键安装 Root CA、节点/平台可视化配置与 URL 改写测试。
- **手动启动 + 状态记忆**：程序启动只打开配置窗口和托盘，不会自动开启代理；点击“启动代理”或托盘菜单后，程序记住上次开启状态并在下次界面中提示。代理仍需用户明确点击启动。
- **内置 CA 管理**：一键生成并导入 Windows 受信任根证书库（`xget-proxy ca install`，默认当前用户库无需管理员权限）。

## 快速开始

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

推送与 `Cargo.toml` 版本一致的 `v<版本>` 标签后，GitHub Actions 会测试、构建并验证 Windows x64 安装包，然后将安装程序和 SHA-256 校验文件发布到该标签的 GitHub Release。
