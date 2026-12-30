# ProxyVane for Android

> **Release Status (`v0.1.0`):** Source-only / deferred. Mobile builds are **not** included in ProxyVane `v0.1.0` official releases; desktop platforms (Windows, macOS, Linux) are Tier 1.

Routes Android device traffic through a SOCKS5 or HTTP CONNECT proxy with per-destination rules (domain wildcards, IP, CIDR, port, protocol), per-app inclusion/exclusion at the VPN layer, and no analytics or telemetry.

## Capabilities & Platform Limits

- **Proxies**: SOCKS5 (TCP + UDP ASSOCIATE) and HTTP CONNECT (TCP), with optional authentication and per-proxy `sendDomain` (5-minute DNS name cache).
- **Rules**: First-match destination rules (`proxy`, `direct`, `block`) plus configurable default action; rule/proxy updates reload live without restarting the VPN.
- **App filtering**: Include all apps, include only selected apps, or exclude selected apps (changing app selection restarts `VpnService`).
- **Android VPN limits**: Individual routing rules match destination only (not per-app), and apps using encrypted DNS (DoH/DoT) match by IP only.

## How It Works

```text
apps -> VpnService (TUN) -> hev-socks5-tunnel -> local router -> proxy / direct / block
```

[hev-socks5-tunnel](https://github.com/heiher/hev-socks5-tunnel) (MIT) converts raw TUN IP packets into TCP/UDP SOCKS5 streams forwarded to the in-app loopback router. The app excludes itself from `VpnService` to prevent routing loops.

- `app/src/main/java/.../model` — Config model and JSON serialization
- `app/src/main/java/.../router` — Rule engine, SOCKS5 server, proxy client, TCP/UDP relays, DNS
- `app/src/main/java/.../vpn` — `VpnService`, native tunnel binding, tunnel state
- `app/src/main/java/.../data` — Config storage
- `app/src/main/java/.../ui` — Activities and fragments
- `fetch-hev.sh` — Fetches pinned `hev-socks5-tunnel` sources

## Building & Testing

Requires Android Studio with NDK installed and Android 10+ (API 29+) device/emulator:

```bash
cd Android
bash fetch-hev.sh
./gradlew test    # runs JVM unit tests in app/src/test
```

Open `Android/` in Android Studio to build native (`arm64-v8a`, `x86_64`) and run the `app` target (`io.github.shuangxingtian.proxyvane`).

## License

MIT License — see [LICENSE](../LICENSE) and [THIRD_PARTY_NOTICES.md](../THIRD_PARTY_NOTICES.md).
