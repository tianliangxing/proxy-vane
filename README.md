<div align="center">

<img src="desktop-tauri/icons/256x256.png" width="92" height="92" alt="ProxyVane 寻风图标" />

# ProxyVane · 寻风

### 让每一次连接，都由你掌控

**跨平台进程级透明代理路由器与流量控制器。**<br/>
在系统网络层按应用、域名、IP 与端口精细分流 TCP / UDP / DNS，支持 SOCKS5、HTTP CONNECT 与多跳代理链——即使目标程序完全无视系统代理，也能稳定接管。

<p>
  <a href="https://github.com/tianliangxing/proxy-vane/releases/latest"><img src="https://img.shields.io/github/v/release/tianliangxing/proxy-vane?style=flat&color=D97757" alt="最新版本" /></a>
  <a href="https://github.com/tianliangxing/proxy-vane/releases"><img src="https://img.shields.io/github/downloads/tianliangxing/proxy-vane/total?style=flat&color=18181b" alt="总下载量" /></a>
  <a href="https://github.com/tianliangxing/proxy-vane/stargazers"><img src="https://img.shields.io/github/stars/tianliangxing/proxy-vane?style=flat&color=18181b" alt="GitHub Stars" /></a>
  <img src="https://img.shields.io/badge/Windows%20%7C%20macOS%20%7C%20Linux%20%7C%20iOS-2563eb?style=flat" alt="多平台支持" />
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-157F5A?style=flat" alt="MIT 开源协议" /></a>
</p>

<p>
  <strong>简体中文</strong> ·
  <a href="README.en.md">English</a> ·
  <a href="#下载与安装">下载与安装</a> ·
  <a href="#proxyvane-解决什么痛点">解决什么痛点</a> ·
  <a href="#核心能力">核心能力</a> ·
  <a href="#工作原理">工作原理</a> ·
  <a href="#平台支持">平台支持</a> ·
  <a href="#源码构建与本地发布">源码构建</a> ·
  <a href="https://github.com/tianliangxing/proxy-vane/issues">反馈问题</a>
</p>

<p><sub>独立的开源衍生项目，基于 <a href="https://github.com/InterceptSuite/ProxyBridge">InterceptSuite/ProxyBridge</a>（MIT License）独立演进与重构。<br/>原上游版权声明与第三方开源组件许可完整保留于 <a href="LICENSE">LICENSE</a> 与 <a href="THIRD_PARTY_NOTICES.md">THIRD_PARTY_NOTICES.md</a>。</sub></p>

</div>

---

## ProxyVane 解决什么痛点？

日常开发和办公中，很多 CLI 工具、AI Agent 客户端、终端程序、游戏和桌面软件压根不读取系统 HTTP 代理；如果直接开全局 TUN/VPN，又容易把内网服务、局域网设备或国内应用一起拖进代理。

ProxyVane 直接在各操作系统的原生网络拦截层按**进程**精细分流，把你手头已有的代理节点变成顺手可控的流量中枢：

| 常见痛点 | ProxyVane 怎么解决 |
| :--- | :--- |
| CLI、AI 工具、开发框架或游戏不走系统代理 | **系统层进程级透明接管**：Windows（WinDivert）、macOS（NetworkExtension）、Linux（eBPF cgroup2）直接按进程拦截 TCP / UDP 流量，无需逐个配 `HTTP_PROXY` 环境变量 |
| 全局代理会把内网、局域网和无关应用全部卷入 | **精细到「应用 + 域名/IP + 端口 + 协议」的分流规则**：支持通配符、CIDR、端口范围、按优先级匹配、常用应用模板与规则匹配模拟器 |
| 底层抓包只看得到目标 IP，域名规则无法生效 | **内建 DNS 域名匹配与远端解析**：透明捕获系统 UDP DNS 建立 IP ↔ 域名映射，让 `*.example.com` 规则准确命中，并支持通过代理远端解析域名 |
| 需要企业网关 + 出口代理两跳或多跳，又难排查哪一跳出问题 | **2–6 跳多跳代理链 + 5 步真实链路诊断**：支持 SOCKS5 / HTTP CONNECT 任意串联，内置经真实 TLS 证书校验的 HTTPS 出口 IP / 归属地检测与 UDP 连通性检测 |
| 实时日志被系统后台进程刷屏，改配置还担心写坏旧数据 | **反噪音焦点连接视图 + 失败快速保护**：默认过滤系统噪音进程；配置采用独立 `ProxyVane/` 目录与 Schema v1 校验，遇到损坏进入只读恢复模式，绝不静默覆盖用户配置 |

> **坦诚说边界**：ProxyVane 是**透明代理路由器与流量控制器**，负责把指定应用的流量转发给你已有的 SOCKS5 / HTTP 代理节点（例如本地 Clash / FlClash、公司 HTTP 网关或 SSH SOCKS 通道），本身**不提供**代理服务器或机场订阅服务。

---

## 下载与安装

前往 **[GitHub Releases](https://github.com/tianliangxing/proxy-vane/releases/latest)** 下载对应平台的安装包。桌面端开箱即用，无需手动安装 Node.js 或运行脚本。

| 平台 | 发布产物 | 安装与说明 |
| :--- | :--- | :--- |
| **Windows 10 / 11 (x64)** | `ProxyVane-Setup-<ver>.exe` | 运行 NSIS 安装程序，自动部署 `ProxyVaneSvc` 系统服务、WinDivert 驱动、Tauri v2 桌面托盘应用与 `proxyvane-cli.exe` |
| **Linux (x64 / arm64)** | `ProxyVane-Linux-{x64,arm64}-v<ver>.tar.gz` | 解压后运行 `sudo ./setup.sh` 部署 eBPF 后台服务 `proxyvane.service`、`ProxyVaneGUI` 与 `proxyvane` 命令行 |
| **macOS 15+ (Universal)** | `ProxyVane-macOS-v<ver>-Universal-unsigned.zip` | 通用二进制（Apple Silicon + Intel）；未签名压缩包，见下方 [macOS 签名说明](#macos-与-ios-签名说明) |
| **iOS 16+** | `ProxyVane-iOS-v<ver>-unsigned.ipa` | 未签名 IPA，适用于 Xcode 本地签名、AltStore / SideStore 或 TrollStore 侧载 |
| **Android** | 源码构建 | 见 [Android/README.md](Android/README.md) |

<details>
<summary id="macos-与-ios-签名说明"><strong>macOS 与 iOS 签名说明 / Windows 驱动拦截提示</strong></summary>

- **macOS 系统扩展权限**：macOS 透明代理依赖 Apple 受限权限（`com.apple.developer.system-extension.install` 与 `com.apple.developer.networking.networkextension`）。在 SIP 开启状态下，未签名或 ad-hoc 自签名构建无法激活系统网络扩展；如需在 macOS 上完整启用透明代理接管，请使用付费 Apple Developer 证书与 Provisioning Profile 自行签名构建（见 [MacOS/README.md](MacOS/README.md)）。若仅需在本机预览界面、管理配置与测试代理节点，可执行 `MacOS/scripts/release-local.sh --install-selfsigned` 安装自签名版。
- **Windows 安全软件 / EDR**：Windows 端使用开源 [WinDivert](https://reqrypt.org/windivert.html) 驱动（`WinDivert64.sys`）。若启动日志出现 `WinDivert could not start (ERROR_NO_SYSTEM_RESOURCES / Win32 error 1450)`，通常表示杀毒软件、EDR 或内存完整性（HVCI）拦截了驱动加载，请将安装目录下的 `WinDivert64.sys` 加入信任白名单后重试。

</details>

---

## 核心能力

<table>
  <tr>
    <td width="50%" valign="top">
      <h3>按应用透明分流</h3>
      <p>按进程名、Bundle ID、可执行路径、目标域名 / IP / CIDR、端口范围与 TCP/UDP 协议精准匹配；支持规则拖拽排序、一键开关、常用模板（如 AI Agent CLI / 浏览器 / 局域网直连）与规则匹配模拟器。</p>
    </td>
    <td width="50%" valign="top">
      <h3>多跳代理链与 5 步真链路诊断</h3>
      <p>支持 SOCKS5、HTTP CONNECT 以及 2–6 跳自由组合的代理链。内置 5 步真实诊断：代理握手、目标隧道连通、往返延迟、SOCKS5 UDP Associate 检测，以及基于 Rustls 完整证书校验的 HTTPS 出口 IP 与归属地查询。</p>
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <h3>统一暖极简桌面体验</h3>
      <p>Windows / Linux（Tauri v2 低内存架构）与 macOS（原生 WKWebView）共享零框架统一 UI。支持暖浅色 / 炭灰深色 / 跟随系统（含原生标题栏实时同步）、简体中文 / English 实时切换，以及同步中英文的动态托盘菜单与状态栏弹窗。</p>
    </td>
    <td width="50%" valign="top">
      <h3>配置隔离与失败快速保护</h3>
      <p>使用独立的 <code>ProxyVane/</code> 配置目录与显式 <code>schemaVersion: 1</code> 演进结构，绝不污染或静默接管旧 <code>ProxyBridge/</code> 目录。支持跨平台导入导出 <code>*.proxyvane.json</code>（默认脱敏凭据）、手动导入旧 <code>.pbprofile</code>、损坏只读保护与有界 IPC 超时控制。</p>
    </td>
  </tr>
</table>

### 更多桌面细节

| 模块 | 能力 |
| :--- | :--- |
| **仪表盘** | 默认代理出口状态与一键启停、实时流量分布（代理 / 拦截 / 直连）、代理节点快捷切换与批量测速、DNS / 日志开关、按应用分流卡片 |
| **实时连接** | 焦点模式（优先看代理与拦截流量）、系统噪音进程静默、时间线 / 按应用分组双视图、悬停冻结、选中连接一键生成规则 |
| **托盘与状态栏** | Windows / Linux 右下角托盘与 macOS 菜单栏弹窗均跟随界面中英文，支持直接查看引擎状态、暂停/恢复/重连、切换默认代理与配置方案、开关 DNS 域名匹配与流量日志 |
| **配置方案（Profiles）** | 多套方案一键切换、复制与隔离持久化；所有路由变更带版本修订号与来源校验，防止并发保存或切方案时的竞态覆盖 |
| **命令行（CLI）** | 提供 `proxyvane`（macOS / Linux）与 `proxyvane-cli.exe`（Windows），方便自动化脚本或无界面环境调用 |

---

## 工作原理

桌面 UI 与 CLI 通过本机 IPC 控制后台引擎，底层引擎在各平台网络栈拦截出站连接，结合 DNS 域名映射表与有序规则列表做出 `PROXY` / `CHAIN` / `DIRECT` / `BLOCK` 决策：

```mermaid
flowchart LR
    apps["应用 / 浏览器 / CLI / 游戏"]
    engine["系统透明拦截引擎<br/>Win: WinDivert + ProxyVaneSvc<br/>macOS: NEAppProxy + NEDNSProxy<br/>Linux: eBPF cgroup2"]
    matcher["规则与 DNS 域名匹配器"]
    direct["DIRECT 直连"]
    block["BLOCK 拦截"]
    proxy["SOCKS5 / HTTP / 多跳代理链"]
    ui["桌面 UI & CLI<br/>Tauri v2 / WKWebView / proxyvane"]

    apps --> engine
    engine --> matcher
    matcher --> direct
    matcher --> block
    matcher --> proxy
    ui <-->|"Named Pipe / Unix Socket / XPC"| engine
```

---

## 平台支持

| 平台 | 系统要求 | 底层拦截引擎 | 客户端形态 | 系统标识 |
| :--- | :--- | :--- | :--- | :--- |
| **Windows** | Windows 10 / 11 (x64) | WinDivert 2.2.2 + `ProxyVaneSvc` | Tauri v2 低内存托盘 UI + CLI | `io.github.shuangxingtian.proxyvane` |
| **macOS** | macOS 15.0+（Apple Silicon / Intel） | `NEAppProxyProvider` + `NEDNSProxyProvider` | 原生 Swift / WKWebView + CLI | `io.github.shuangxingtian.proxyvane` |
| **Linux** | 支持 `cgroup2` 与 BTF 的内核（x64 / arm64） | eBPF + `libproxyvane` + `proxyvane.service` | Tauri v2 UI + CLI | `io.github.shuangxingtian.proxyvane` |
| **iOS** | iOS 16.0+ | `NEPacketTunnelProvider` + `hev-socks5-tunnel` | 原生 SwiftUI App | `io.github.shuangxingtian.proxyvane.ios` |
| **Android** | Android（源码构建） | `VpnService` + `hev-socks5-tunnel` | 原生 Android App | `io.github.shuangxingtian.proxyvane` |

---

## 目录与文档索引

| 目录 / 文档 | 说明 |
| :--- | :--- |
| [`desktop-tauri/`](desktop-tauri/) | Windows 与 Linux 共用的 Rust 控制器、原子化配置存储、双语动态托盘与 Tauri v2 壳层 |
| [`ui/`](ui/README.md) | 零框架共享桌面前端与自动化回归测试 |
| [`Windows/`](Windows/README.md) | WinDivert C 引擎、`ProxyVaneSvc` 服务、CLI、NSIS 安装包与真实驱动 E2E 测试 |
| [`Linux/`](Linux/README.md) | eBPF 内核程序、C 守护进程、Profile 解析器与 `systemd` 部署脚本 |
| [`MacOS/`](MacOS/README.md) | macOS System Extension、WKWebView 宿主应用、CLI 与 Swift 逻辑测试 |
| [`iOS/`](iOS/README.md) | iOS Packet Tunnel 扩展、SwiftUI 应用与路由单元测试 |
| [`Android/`](Android/README.md) | Android `VpnService` 应用与 JVM 单元测试 |
| [`tests/vectors/`](tests/vectors/README.md) | 跨平台规则匹配与回退契约测试向量 |
| [`CONTRIBUTING.md`](CONTRIBUTING.md) | 开发环境搭建、代码规范与完整发布流程 |
| [`SECURITY.md`](SECURITY.md) | 安全策略与漏洞反馈渠道 |

---

## 源码构建与本地发布

### 运行本地测试

```bash
# 共享前端测试（零 node_modules，需要 Node.js 22+）
node --test ui/tests/*.mjs

# Rust 桌面控制器、托盘与 TLS 出口检测测试
cargo test --manifest-path desktop-tauri/Cargo.toml --lib --locked

# 跨平台规则契约向量校验
python3 tests/vectors/check --contracts --replay linux macos

# macOS Swift 逻辑测试
bash MacOS/tests/logic/run.sh

# Windows HTTP CONNECT 宿主机测试（可在 macOS / Linux 运行）
bash Windows/tests/run_http_connect_host.sh

# Linux Profile 解析器测试（ASan + UBSan）
bash Linux/profile/tests/run_tests.sh
```

### 发布流程（CI + 本机 Xcode 混合发布）

ProxyVane 采用 **GitHub Actions（Windows + Linux）+ 本机 Xcode（macOS + iOS）** 混合发布流程，避免 GitHub macOS runner 队列阻塞：

```bash
# 1. 推送版本标签：GitHub Actions 自动构建并上传 Windows + Linux (x64/arm64) Draft Release
git tag -a v0.1.0 -m "ProxyVane v0.1.0"
git push origin v0.1.0

# 2. 在本机 Mac 上用 Xcode 一键构建上传 macOS Universal (.zip) + iOS (.ipa) 并直接 Publish
scripts/release-apple-local.sh --tag v0.1.0 --upload --cleanup-artifact --publish
```

详细平台编译与签名步骤请参阅 [CONTRIBUTING.md](CONTRIBUTING.md)。

---

## 开源协议与第三方声明

- ProxyVane 源码基于 **[MIT License](LICENSE)** 开源。
- Windows 发布包包含并动态链接 [WinDivert](https://reqrypt.org/windivert.html)（LGPLv3 / GPLv2）；移动端使用 [hev-socks5-tunnel](https://github.com/heiher/hev-socks5-tunnel)（MIT / lwIP BSD-3-Clause）；Linux 端链接 `libbpf`（LGPL-2.1 / BSD-2-Clause）。完整归属与许可信息请见 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)。
