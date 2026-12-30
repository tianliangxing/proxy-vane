# ProxyVane for Windows

Route any Windows application through SOCKS5 proxies, HTTP CONNECT proxies, or multi-hop proxy chains without changing the application. Built on the WinDivert kernel driver, a dedicated LocalSystem service (`ProxyVaneSvc`), and the unified Tauri v2 desktop UI (`ProxyVane.exe`).

See the [root README](../README.md) for overall project architecture, provenance, and cross-platform capabilities.

## Architecture & Packet Flow

ProxyVane never modifies the target application. `ProxyVaneSvc.exe` hosts `ProxyVaneCore.dll` and the WinDivert kernel driver, while the low-memory Tauri v2 UI (`ProxyVane.exe`) communicates with the service over a restricted Named Pipe.

```mermaid
flowchart TD
    A["Application sends a packet<br/>(TCP SYN or UDP datagram)"] --> B["WinDivert.sys driver captures it<br/>before it reaches the network"]
    B --> C["ProxyVane engine<br/>identifies the owning process<br/>and evaluates rules"]
    C -->|"Direct, or no rule matched"| D["Packet re-injected unchanged"]
    C -->|"Block"| E["Packet dropped"]
    C -->|"Proxy"| F["Original destination saved;<br/>packet redirected to local relay<br/>(TCP 34010 / UDP 34011)"]
    D --> N["Network and destination server"]
    F --> R["Relay accepts connection<br/>and looks up original destination"]
    R --> P["Relay connects to proxy / chain<br/>SOCKS5 or HTTP CONNECT<br/>(UDP: SOCKS5 UDP ASSOCIATE)"]
    P --> S["Proxy forwards to destination"]
    S -. "reply" .-> R
    R -. "original source address restored,<br/>packet re-injected" .-> A
```

Only the first packet of a Direct or Blocked connection is inspected; Windows carries the rest. A proxied connection remains in the local relay for its lifetime.

## Configuration Storage

ProxyVane stores its desktop profiles and settings in an isolated directory under `%APPDATA%\ProxyVane\` using versioned Schema v1 JSON (`settings.json` and `profiles/*.json`). It does not read or overwrite legacy `ProxyVane` configuration folders; legacy `.pbprofile` files can be imported manually from the UI.

## Build from Source

### Requirements

- Windows 10/11 (64-bit)
- Visual Studio 2022 or later with the **Desktop development with C++** workload (MSVC `cl.exe`)
- Rust toolchain (`cargo`) for building the Tauri v2 GUI (`desktop-tauri/`)
- **WinDivert 2.2.2-A** extracted to `C:\WinDivert-2.2.2-A\` (from [reqrypt.org/windivert.html](https://reqrypt.org/windivert.html))
- **NSIS** + EnVar plugin (optional, for building `ProxyVane-Setup-0.1.0.exe`)

### Build Script (Recommended)

```powershell
cd Windows
.\compile.ps1 -NoSign
```

`compile.ps1` builds and stages all outputs in `Windows\output\`:
- `ProxyVane.exe` — Tauri v2 desktop UI (built from `desktop-tauri/`)
- `ProxyVaneSvc.exe` — LocalSystem Windows service owning WinDivert and Named Pipe IPC
- `ProxyVaneCore.dll` — Native WinDivert packet-interception and relay engine
- `proxyvane-cli.exe` — Native command-line client
- `WinDivert.dll`, `WinDivert64.sys` — WinDivert runtime and driver
- `LICENSE`, `THIRD_PARTY_NOTICES.md` — Bundled license and LGPLv3/third-party disclosures
- `ProxyVane-Setup-0.1.0.exe` — NSIS installer (when NSIS is installed)

## Testing

### Unit & Contract Tests (No Driver Loaded)

```powershell
cd Windows
.\tests\run_tests.ps1
```

On macOS/Linux hosts, you can also run the standalone HTTP CONNECT host shim suite:

```bash
bash Windows/tests/run_http_connect_host.sh
```

### Real-Driver End-to-End Tests (CI / Disposable VM Only)

`Windows/tests/e2e/run_e2e.ps1` loads the real WinDivert kernel driver and routes traffic through local test proxies. It refuses to run outside CI unless `-IKnowThisLoadsTheKernelDriver` is passed explicitly on a disposable VM.

## License

MIT License — see [LICENSE](../LICENSE) and [THIRD_PARTY_NOTICES.md](../THIRD_PARTY_NOTICES.md) (WinDivert LGPLv3/GPLv2 notice).
