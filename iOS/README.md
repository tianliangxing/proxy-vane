# ProxyVane for iOS

> **Release Status (`v0.1.0`):** Source-only / deferred. Mobile builds are **not** included in ProxyVane `v0.1.0` official releases; desktop platforms (Windows, macOS, Linux) are Tier 1.

Routes iPhone or iPad traffic through a SOCKS5 or HTTP CONNECT proxy with per-destination rules (domain wildcards, IP, CIDR, port, protocol) and no analytics or telemetry.

## Capabilities & Platform Limits

- **Proxies**: SOCKS5 (TCP + UDP ASSOCIATE) and HTTP CONNECT (TCP), with optional authentication and per-proxy `sendDomain` (5-minute DNS name cache).
- **Rules**: First-match destination rules (`proxy`, `direct`, `block`) plus configurable default action; changes reload without stopping the active tunnel.
- **iOS VPN limits**: Apple's `NEPacketTunnelProvider` does not expose per-app identity on unmanaged devices, so rules match by destination only. Broadcast/multicast traffic cannot traverse SOCKS5/HTTP proxies, and apps using encrypted DNS (DoH/DoT) match by IP only.

## How It Works

```text
all apps -> NEPacketTunnelProvider -> hev-socks5-tunnel -> local router (::1) -> proxy / direct / block
```

[hev-socks5-tunnel](https://github.com/heiher/hev-socks5-tunnel) (MIT) converts raw TUN IP packets into TCP/UDP SOCKS5 streams forwarded to the in-extension router on `::1`. The app and extension share configuration via App Group `group.io.github.shuangxingtian.proxyvane`.

- `ProxyVane/App` — SwiftUI interface
- `ProxyVane/Shared` — Shared config model and App Group storage
- `ProxyVane/Tunnel` — `PacketTunnelProvider`, local router, rule engine, proxy client, UDP relay, DNS
- `Vendor/build-hev.sh` — Builds pinned `HevSocks5Tunnel.xcframework`
- `tests/` — macOS host unit and loopback end-to-end tests

## Building & Testing

**Host tests (macOS, no device or signing required):**

```bash
bash iOS/tests/run.sh
```

**Device build (Xcode 16+, [XcodeGen](https://github.com/yonaskolb/XcodeGen), Apple Developer account):**

```bash
cd iOS
bash Vendor/build-hev.sh
cp Signing.example.xcconfig Signing.xcconfig   # set your Team ID
xcodegen generate
open ProxyVane.xcodeproj
```

Bundle identifiers: `io.github.shuangxingtian.proxyvane.ios` (app) and `io.github.shuangxingtian.proxyvane.ios.tunnel` (extension).

## License

MIT License — see [LICENSE](../LICENSE) and [THIRD_PARTY_NOTICES.md](../THIRD_PARTY_NOTICES.md).
