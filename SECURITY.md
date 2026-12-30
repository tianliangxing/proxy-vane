# Security Policy

## Supported Versions

ProxyVane `0.1.x` actively supports Tier 1 desktop platforms with security updates:

| Platform | Supported Version | Status |
| --- | --- | --- |
| Windows | `0.1.x` | Supported |
| macOS | `0.1.x` | Supported |
| Linux | `0.1.x` | Supported |
| iOS / Android | Deferred (source only) | Not released in `0.1.x` |

## Reporting a Vulnerability

Please **do not** open a public GitHub issue or disclose security vulnerabilities publicly before a fix is coordinated.

Report vulnerabilities privately via GitHub Security Advisories:

- **Security Advisories:** https://github.com/ShuangxingTian/proxy-vane/security/advisories

### What to Include

- Vulnerability class and affected platform(s) / version
- Step-by-step reproduction instructions or minimal proof of concept
- Impact assessment and any suggested mitigation

### Response Targets

- **Initial acknowledgment:** within 48 hours
- **Triage & severity assessment:** within 7 days
- **Coordinated disclosure:** agreed with the reporter after fixes are released

ProxyVane is an independent open-source project and does not offer monetary bug bounties. Reporters receive credit in advisories and release notes unless they prefer anonymity.

## Security Model & Architecture

### Windows

- **Components:** `ProxyVane.exe` (Tauri v2 desktop UI, standard user), `ProxyVaneSvc.exe` (LocalSystem Windows service), `ProxyVaneCore.dll` (WinDivert packet engine), `proxyvane-cli.exe` (CLI).
- **Privilege separation:** Only `ProxyVaneSvc.exe` runs as `LocalSystem` to manage `WinDivert64.sys`; `ProxyVane.exe` communicates with the service over an ACL-restricted Named Pipe.
- **Local relays:** TCP `127.0.0.1:34010` and UDP `127.0.0.1:34011` bind to loopback only (not reachable from remote hosts).
- **Configuration storage:** Isolated under `%APPDATA%\ProxyVane\` (Schema v1 JSON). Proxy usernames and passwords are stored in **plaintext** readable by the current user and local administrators.

### Linux

- **Components:** `proxyvane` (CLI & `proxyvane.service` systemd daemon with `CAP_BPF`/`CAP_NET_ADMIN` + systemd sandboxing), `libproxyvane.so` (eBPF `cgroup2` + relay), `ProxyVaneGUI` (Tauri v2 desktop UI).
- **IPC access control:** The daemon Unix socket restricts access to members of the dedicated `proxyvane` group.
- **Configuration storage:** User profiles in `$XDG_CONFIG_HOME/ProxyVane` (`~/.config/ProxyVane`); daemon boot profile in `/etc/proxyvane`. Proxy credentials are stored in **plaintext** with user/service file permissions.

### macOS

- **Components:** `ProxyVane.app` (sandboxed Swift/WKWebView app + CLI mode) and `io.github.shuangxingtian.proxyvane.extension` (Network System Extension hosting `NEAppProxyProvider` and `NEDNSProxyProvider`).
- **DNS cache:** Domain-to-IP mappings collected by `NEDNSProxyProvider` stay **in memory only** and are cleared when the extension stops.
- **Hardened runtime & entitlements:** Both app and extension enable Hardened Runtime; the extension requires explicit user approval in macOS System Settings.
- **Configuration storage:** Profiles and settings are stored in the app container (`~/Library/Containers/io.github.shuangxingtian.proxyvane/Data/Library/Preferences/` and Application Support) in **plaintext** (not Keychain).

## Security Controls & Accepted Risks

### Built-In Protections

- **Redacted profile exports by default:** Exporting a profile (`*.proxyvane.json`) strips proxy usernames and passwords unless the user explicitly enables credential inclusion.
- **Strict pre-commit validation:** Imported profiles and legacy `.pbprofile` files are validated for format, port bounds, rule/proxy references, and chain invariants before being persisted or synced to the engine.
- **Read-only recovery mode:** Corrupted settings or profile files are backed up and enter read-only recovery mode instead of being silently overwritten or replaced with empty defaults.
- **Disabled default update feed:** Automatic remote update checks are disabled unless an explicit update feed is configured; official binaries are distributed via GitHub Releases (`https://github.com/ShuangxingTian/proxy-vane/releases`).

### Accepted Risks & Known Limitations

1. **Plaintext local credential storage:** Proxy credentials in local configuration files are not encrypted with OS Keychain/DPAPI. Protect local user accounts and disk encryption accordingly.
2. **Opt-in credential exports:** If you explicitly choose to include credentials when exporting a profile, treat the resulting file as sensitive and never upload it to issues or repositories.
3. **Fail-closed proxy behavior:** When a matched proxy is unreachable or returns an error, ProxyVane fails the connection and logs the error rather than silently bypassing the proxy to direct traffic.
4. **UDP over HTTP proxies:** HTTP CONNECT proxies cannot carry UDP; use a SOCKS5 proxy supporting `UDP ASSOCIATE` for UDP traffic.
5. **macOS System Extension lifecycle:** If `ProxyVane.app` crashes or is force-killed, the System Extension retains its active rules until the app is relaunched or the extension is stopped.
6. **macOS UDP rule granularity:** Apple's `NEAppProxyProvider` does not supply initial UDP destination metadata when creating a flow, so macOS UDP rules match by process/application.

## Third-Party Dependencies

ProxyVane tracks advisories for bundled and linked dependencies including WinDivert (Windows), `libbpf` / `elfutils` / `zlib` (Linux), Tauri v2 / Rust crates (desktop), and `hev-socks5-tunnel` (deferred mobile targets). See [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) for full details.
