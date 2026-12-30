<div align="center">

<img src="desktop-tauri/icons/256x256.png" width="92" height="92" alt="ProxyVane Icon" />

# ProxyVane · 寻风

### Take control of every connection.

**Cross-platform, process-level transparent proxy router and traffic controller.**<br/>
Route TCP, UDP, and DNS per application by process, domain, IP, or port through SOCKS5, HTTP CONNECT, or multi-hop proxy chains — even for apps and CLIs that completely ignore system proxy settings.

<p>
  <a href="https://github.com/tianliangxing/proxy-vane/releases/latest"><img src="https://img.shields.io/github/v/release/tianliangxing/proxy-vane?style=flat&color=D97757" alt="Latest Release" /></a>
  <a href="https://github.com/tianliangxing/proxy-vane/releases"><img src="https://img.shields.io/github/downloads/tianliangxing/proxy-vane/total?style=flat&color=18181b" alt="Total Downloads" /></a>
  <a href="https://github.com/tianliangxing/proxy-vane/stargazers"><img src="https://img.shields.io/github/stars/tianliangxing/proxy-vane?style=flat&color=18181b" alt="GitHub Stars" /></a>
  <img src="https://img.shields.io/badge/Windows%20%7C%20macOS%20%7C%20Linux%20%7C%20iOS-2563eb?style=flat" alt="Platforms" />
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-157F5A?style=flat" alt="MIT License" /></a>
</p>

<p>
  <a href="README.md">简体中文</a> ·
  <strong>English</strong> ·
  <a href="#downloads--installation">Downloads</a> ·
  <a href="#why-proxyvane">Why ProxyVane</a> ·
  <a href="#key-capabilities">Capabilities</a> ·
  <a href="#how-it-works">How It Works</a> ·
  <a href="#platforms">Platforms</a> ·
  <a href="#building--releasing">Build & Release</a> ·
  <a href="https://github.com/tianliangxing/proxy-vane/issues">Issues</a>
</p>

<p><sub>An independent open-source project derived from <a href="https://github.com/InterceptSuite/ProxyBridge">InterceptSuite/ProxyBridge</a> (MIT License).<br/>Original copyright notices and third-party license disclosures are preserved in <a href="LICENSE">LICENSE</a> and <a href="THIRD_PARTY_NOTICES.md">THIRD_PARTY_NOTICES.md</a>.</sub></p>

</div>

---

## Why ProxyVane?

Many developer CLIs, AI agent runtimes, games, and desktop applications ignore OS HTTP proxy settings completely — yet turning on a global TUN/VPN drags LAN devices, internal corporate services, and unrelated apps into the tunnel.

ProxyVane intercepts traffic at each platform's native networking layer and routes connections **per process** to the proxies you already run:

| Common Pain Point | How ProxyVane Solves It |
| :--- | :--- |
| CLIs, AI agents, toolchains, or games ignore system proxy settings | **OS-level per-process transparent interception**: WinDivert (Windows), NetworkExtension (macOS), and eBPF cgroup2 (Linux) capture TCP/UDP directly by process without juggling `HTTP_PROXY` variables |
| Global VPN / TUN routes LAN, internal tools, and unrelated apps indiscriminately | **Granular app + domain/IP + port + protocol rules**: wildcards, CIDR ranges, port ranges, top-down priority matching, starter app templates, and a live rule-match simulator |
| Low-level packet interception only sees IPs, breaking domain-based rules | **Built-in DNS domain matching & remote resolution**: transparently intercepts system UDP DNS to build IP ↔ domain mappings so `*.example.com` rules match accurately, with optional remote DNS over SOCKS5/HTTP |
| Multi-hop corporate gateway + exit proxy chains are tedious to configure and debug | **2–6 hop proxy chains + 5-step verified diagnostics**: mix SOCKS5 and HTTP CONNECT hops with end-to-end handshake, latency, SOCKS5 UDP Associate, and Rustls certificate-verified HTTPS exit-IP & region checks |
| Live connection logs drown in OS background noise, or config bugs overwrite user files | **Anti-noise focus view + fail-fast storage protection**: mutes noisy OS daemons by default; stores isolated Schema v1 profiles under `ProxyVane/` (never touching legacy `ProxyBridge/` dirs) and enters read-only recovery if corrupted |

> **Scope note**: ProxyVane is a **transparent proxy router and traffic controller** that sends selected app traffic through your existing SOCKS5 / HTTP proxies (e.g., local Clash/FlClash, corporate gateways, or SSH SOCKS tunnels). It does **not** bundle or sell VPN servers.

---

## Downloads & Installation

Grab the latest packages from **[GitHub Releases](https://github.com/tianliangxing/proxy-vane/releases/latest)**. Desktop builds are self-contained and require no Node.js runtime.

| Platform | Release Asset | Installation Notes |
| :--- | :--- | :--- |
| **Windows 10 / 11 (x64)** | `ProxyVane-Setup-<ver>.exe` | NSIS installer bundling `ProxyVaneSvc`, WinDivert driver, Tauri v2 tray UI, and `proxyvane-cli.exe` |
| **Linux (x64 / arm64)** | `ProxyVane-Linux-{x64,arm64}-v<ver>.tar.gz` | Extract and run `sudo ./setup.sh` to deploy eBPF `proxyvane.service`, `ProxyVaneGUI`, and the `proxyvane` CLI |
| **macOS 15+ (Universal)** | `ProxyVane-macOS-v<ver>-Universal-unsigned.zip` | Universal binary (`arm64 + x86_64`); unsigned archive — see [signing notes](#macos-ios--windows-driver-notes) below |
| **iOS 16+** | `ProxyVane-iOS-v<ver>-unsigned.ipa` | Unsigned IPA for local Xcode signing, AltStore / SideStore, or TrollStore |
| **Android** | Source build | See [Android/README.md](Android/README.md) |

<details>
<summary id="macos-ios--windows-driver-notes"><strong>macOS / iOS Signing Notes & Windows Driver Tips</strong></summary>

- **macOS System Extension entitlements**: Transparent proxying on macOS requires Apple Restricted Entitlements (`com.apple.developer.system-extension.install` and `com.apple.developer.networking.networkextension`). Under SIP, unsigned or ad-hoc builds cannot activate the system extension; sign locally with a paid Apple Developer certificate and provisioning profiles for full interception (see [MacOS/README.md](MacOS/README.md)). For local UI/config preview and proxy testing, run `MacOS/scripts/release-local.sh --install-selfsigned`.
- **Windows AV / EDR**: Windows interception uses the open-source [WinDivert](https://reqrypt.org/windivert.html) driver (`WinDivert64.sys`). If startup logs report `WinDivert could not start (ERROR_NO_SYSTEM_RESOURCES / Win32 error 1450)`, check whether antivirus/EDR or Memory Integrity (HVCI) blocked `WinDivert64.sys` and whitelist it in the ProxyVane install directory.

</details>

---

## Key Capabilities

<table>
  <tr>
    <td width="50%" valign="top">
      <h3>Per-App Transparent Routing</h3>
      <p>Match by process name, bundle ID, executable path, target host/domain/CIDR, port range, and TCP/UDP protocol. Drag to reorder priorities, toggle rules live, apply starter templates, and verify behavior with the built-in match simulator.</p>
    </td>
    <td width="50%" valign="top">
      <h3>Multi-Hop Chains & 5-Step Diagnostics</h3>
      <p>Combine SOCKS5 and HTTP CONNECT proxies into 2–6 hop chains. Built-in 5-step testing validates proxy reachability, tunnel establishment, RTT latency, SOCKS5 UDP Associate, and Rustls certificate-verified HTTPS exit IP & region.</p>
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <h3>Unified Minimalist Desktop UI</h3>
      <p>Shared zero-framework frontend across Windows/Linux (low-memory Tauri v2) and macOS (native WKWebView). Features warm light / charcoal dark / system themes with synced native titlebars, live English & Chinese switching, and a bilingual dynamic tray menu & macOS menu bar popover.</p>
    </td>
    <td width="50%" valign="top">
      <h3>Isolated Profiles & Fail-Fast Reliability</h3>
      <p>Versioned Schema v1 configs stored in an isolated <code>ProxyVane/</code> directory (never silently migrating or modifying legacy <code>ProxyBridge/</code> data). Portable <code>*.proxyvane.json</code> export with credentials redacted by default, manual legacy <code>.pbprofile</code> import, read-only corruption recovery, and bounded IPC timeouts.</p>
    </td>
  </tr>
</table>

### Desktop Highlights

| Area | Capabilities |
| :--- | :--- |
| **Dashboard** | Default proxy exit status & power toggle, live traffic split (Proxy / Block / Direct), quick proxy switcher & test-all, DNS/logging toggles, and per-app routing overview |
| **Live Connections** | Focus filter (Proxy & Block first), customizable system-noise muting, timeline & grouped-by-app views, hover-to-freeze, and one-click rule creation from any connection |
| **Tray & Menu Bar** | Bilingual Windows/Linux system tray and macOS menu bar popover showing live engine status, Pause/Resume/Reconnect, Default Proxy submenu with latency, Profile switcher, and DNS/Logging toggles |
| **Profiles** | Switch, duplicate, import, and export profiles atomically with origin & revision checks preventing concurrent save races |
| **CLI** | `proxyvane` (macOS / Linux) and `proxyvane-cli.exe` (Windows) for scripted or headless workflows |

---

## How It Works

The unified desktop shell and CLI control a platform-native interception engine over local IPC. Outbound connections are matched against the DNS domain table and ordered rules to route each flow as `PROXY`, `CHAIN`, `DIRECT`, or `BLOCK`:

```mermaid
flowchart LR
    apps["Apps / Browsers / CLIs / Games"]
    engine["OS Interception Engine<br/>Win: WinDivert + ProxyVaneSvc<br/>macOS: NEAppProxy + NEDNSProxy<br/>Linux: eBPF cgroup2"]
    matcher["Rule & DNS Domain Matcher"]
    direct["DIRECT"]
    block["BLOCK"]
    proxy["SOCKS5 / HTTP / Multi-Hop Chain"]
    ui["Desktop UI & CLI<br/>Tauri v2 / WKWebView / proxyvane"]

    apps --> engine
    engine --> matcher
    matcher --> direct
    matcher --> block
    matcher --> proxy
    ui <-->|"Named Pipe / Unix Socket / XPC"| engine
```

---

## Platforms

| Platform | Requirements | Interception Engine | App Shell / CLI | System Identifier |
| :--- | :--- | :--- | :--- | :--- |
| **Windows** | Windows 10 / 11 (x64) | WinDivert 2.2.2 + `ProxyVaneSvc` | Tauri v2 low-memory tray + CLI | `io.github.shuangxingtian.proxyvane` |
| **macOS** | macOS 15.0+ (Apple Silicon / Intel) | `NEAppProxyProvider` + `NEDNSProxyProvider` | Native Swift / WKWebView + CLI | `io.github.shuangxingtian.proxyvane` |
| **Linux** | Kernel with `cgroup2` & BTF (x64 / arm64) | eBPF + `libproxyvane` + `proxyvane.service` | Tauri v2 UI + CLI | `io.github.shuangxingtian.proxyvane` |
| **iOS** | iOS 16.0+ | `NEPacketTunnelProvider` + `hev-socks5-tunnel` | Native SwiftUI App | `io.github.shuangxingtian.proxyvane.ios` |
| **Android** | Android (source build) | `VpnService` + `hev-socks5-tunnel` | Native Android App | `io.github.shuangxingtian.proxyvane` |

---

## Repository & Documentation

| Path | Description |
| :--- | :--- |
| [`desktop-tauri/`](desktop-tauri/) | Unified Rust controller, atomic profile store, bilingual dynamic tray, and Tauri v2 shell (Windows & Linux) |
| [`ui/`](ui/README.md) | Zero-framework shared desktop UI and automated regression tests |
| [`Windows/`](Windows/README.md) | WinDivert C engine, `ProxyVaneSvc`, CLI, NSIS installer, and real-driver E2E tests |
| [`Linux/`](Linux/README.md) | eBPF kernel programs, C daemon, profile parser, and `systemd` setup scripts |
| [`MacOS/`](MacOS/README.md) | macOS System Extension, WKWebView host app, CLI runner, and Swift logic test suite |
| [`iOS/`](iOS/README.md) | iOS Packet Tunnel extension, SwiftUI app, and host router tests |
| [`Android/`](Android/README.md) | Android `VpnService` app and JVM unit tests |
| [`tests/vectors/`](tests/vectors/README.md) | Shared cross-platform rule matching and fallback contract vectors |
| [`CONTRIBUTING.md`](CONTRIBUTING.md) | Build prerequisites, coding standards, and full release workflow |
| [`SECURITY.md`](SECURITY.md) | Security policy and vulnerability reporting |

---

## Building & Releasing

### Running Local Checks

```bash
# Shared UI tests (zero node_modules; Node.js 22+)
node --test ui/tests/*.mjs

# Rust desktop controller, tray & TLS exit-IP tests
cargo test --manifest-path desktop-tauri/Cargo.toml --lib --locked

# Cross-platform rule vectors & contracts
python3 tests/vectors/check --contracts --replay linux macos

# macOS Swift logic tests
bash MacOS/tests/logic/run.sh

# Windows HTTP CONNECT host shim tests (macOS/Linux)
bash Windows/tests/run_http_connect_host.sh

# Linux profile parser tests (ASan + UBSan)
bash Linux/profile/tests/run_tests.sh
```

### Hybrid Release Flow (GitHub Actions + Local Xcode)

ProxyVane builds **Windows + Linux (`x64`/`arm64`) on GitHub Actions** and **macOS + iOS locally via Xcode** so releases never stall on congested GitHub macOS runners:

```bash
# 1. Push a version tag: GitHub Actions builds & uploads Windows + Linux draft release assets
git tag -a v0.1.0 -m "ProxyVane v0.1.0"
git push origin v0.1.0

# 2. Build & upload macOS Universal (.zip) + iOS (.ipa) locally via Xcode and publish the Release
scripts/release-apple-local.sh --tag v0.1.0 --upload --cleanup-artifact --publish
```

See [CONTRIBUTING.md](CONTRIBUTING.md) for platform build and signing details.

---

## License & Third-Party Notices

- ProxyVane source code is licensed under the **[MIT License](LICENSE)**.
- Windows releases bundle and dynamically link [WinDivert](https://reqrypt.org/windivert.html) (LGPLv3 / GPLv2). Mobile builds use [hev-socks5-tunnel](https://github.com/heiher/hev-socks5-tunnel) (MIT / lwIP BSD-3-Clause), and Linux builds link `libbpf` (LGPL-2.1 / BSD-2-Clause). See [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) for full notices and source links.
