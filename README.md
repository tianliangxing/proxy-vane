# ProxyVane（寻风）

**Take control of every connection. / 让每一次连接，都由你掌控。**

ProxyVane is an independent, cross-platform, process-level transparent proxy router and traffic controller. Route TCP, UDP, and DNS traffic per application through SOCKS5 proxies, HTTP CONNECT proxies, multi-hop proxy chains, direct connections, or block rules — even for applications that ignore system proxy settings.

> **Upstream Provenance**: ProxyVane is an independent open-source project derived from [InterceptSuite/ProxyBridge](https://github.com/InterceptSuite/ProxyBridge) (MIT License). Original copyright notices and third-party license disclosures are preserved in [LICENSE](LICENSE) and [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

---

## Platform Support Matrix

| Tier | Platform | Interception Engine | Desktop / App Shell | Release Status (`v0.1.0`) | System Identifier |
|---|---|---|---|---|---|
| **Tier 1 (Primary)** | **Windows** | WinDivert 2.2.2 (`ProxyVaneSvc` + Named Pipe IPC) | Tauri v2 low-memory tray + shared `ui/` | Released | `io.github.shuangxingtian.proxyvane` |
| **Tier 1 (Primary)** | **macOS** | `NEAppProxyProvider` + `NEDNSProxyProvider` System Extension | Native Swift/WKWebView + shared `ui/` + CLI | Released (local Xcode Universal build) | `io.github.shuangxingtian.proxyvane` |
| **Tier 1 (Primary)** | **Linux** | eBPF (`cgroup2` + BTF) daemon (`proxyvane.service`) | Tauri v2 + shared `ui/` + CLI | Released | `io.github.shuangxingtian.proxyvane` |
| **Tier 2** | **iOS** | `NEPacketTunnelProvider` + `hev-socks5-tunnel` | SwiftUI App | Released (local Xcode unsigned `.ipa`) | `io.github.shuangxingtian.proxyvane.ios` |
| **Tier 2 (Deferred)** | **Android** | `VpnService` + `hev-socks5-tunnel` | Native Android App | Source only (deferred; not in `v0.1.0` releases) | `io.github.shuangxingtian.proxyvane` |

---

## Key Capabilities

- **Per-Application & Process Routing**: Match by process/application name, target IP/CIDR/domain wildcards, port ranges, and TCP/UDP protocol.
- **SOCKS5, HTTP CONNECT & Multi-Hop Chains**: Support 2–6 hop proxy chains, optional remote DNS resolution (`sendDomain`), and built-in proxy/chain health & exit-IP checks.
- **Isolated Configuration & Versioned Evolution (Schema v1)**: ProxyVane stores settings and profiles in its own isolated `ProxyVane/` configuration directory (never modifying or silently inheriting legacy `ProxyBridge/` directories) with explicit `schemaVersion` versioning for safe forward upgrades (`0.1.0+`). Export and import portable `*.proxyvane.json` profiles across desktop platforms with credentials redacted by default, strict pre-commit validation, and manual import of legacy `.pbprofile` / macOS profile files.
- **Fail-Fast Reliability**: Read-only recovery mode when configuration files are corrupted (never silently overwriting user files), origin-scoped optimistic concurrency across profile switches, transitive chain health invalidation, and bounded IPC timeouts.

---

## Repository Layout

- `desktop-tauri/` — Unified Rust controller, atomic profile store, and Tauri v2 shell for Windows & Linux
- `ui/` — Shared zero-framework desktop UI and regression test suite (`node --test ui/tests/*.mjs`)
- `Windows/` — WinDivert C engine, `ProxyVaneSvc` Windows service, CLI, and NSIS installer script
- `Linux/` — eBPF kernel programs, `libproxyvane` / C daemon, profile parser, and systemd deployment scripts
- `MacOS/` — macOS System Extension, WKWebView host app, CLI runner, and Swift logic test suite
- `iOS/` — iOS Packet Tunnel extension, SwiftUI app, and host router tests
- `Android/` — Android `VpnService` app and JVM unit tests
- `tests/` — Shared cross-platform rule matching and fallback contract vectors (`tests/vectors/check`)

---

## Running Local Checks

```bash
# Shared UI tests
node --test ui/tests/*.mjs

# Rust desktop controller & profile store tests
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

---

## License & Third-Party Notices

- ProxyVane source code is licensed under the [MIT License](LICENSE).
- Windows releases dynamically link and bundle [WinDivert](https://reqrypt.org/windivert.html) (LGPLv3 / GPLv2). Mobile builds use [hev-socks5-tunnel](https://github.com/heiher/hev-socks5-tunnel) (MIT / lwIP BSD-3-Clause), and Linux builds link `libbpf` (LGPL-2.1 / BSD-2-Clause). See [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) for complete notices and source links.
