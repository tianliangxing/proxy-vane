# ProxyVane for macOS

ProxyVane for macOS is a transparent process-level proxy built on Apple's Network Extension framework (`NEAppProxyProvider` + `NEDNSProxyProvider`) with a native Swift/WKWebView shell (`ProxyVane.app`) hosting the shared `ui/` interface and an integrated `proxyvane` CLI mode.

See the [root README](../README.md) for overall project architecture, provenance, and cross-platform capabilities.

## Architecture & Flow Handling

macOS delivers outbound sockets as flows to the ProxyVane System Extension rather than raw packets.

```mermaid
flowchart TD
    A["Application opens a socket"] --> B["macOS Network Extension<br/>offers new flow to the<br/>ProxyVane system extension"]
    B --> C["TCP: handleNewFlow<br/>UDP: handleNewUDPFlow<br/>(destination, bundle ID, process)"]
    C --> D["Extension evaluates rules<br/>(RuleMatcher)"]
    D -->|"Direct, or no rule matched"| E["Extension declines flow;<br/>macOS sends traffic directly"]
    D -->|"Block"| F["Extension closes the flow"]
    D -->|"Proxy"| G["Extension connects to proxy / chain<br/>TCP: SOCKS5 or HTTP CONNECT<br/>UDP: SOCKS5 UDP ASSOCIATE"]
    E --> N["Network and destination server"]
    G --> P["Proxy forwards to destination"]
    G -. "extension relays bidirectional data" .-> A
    P -. "reply" .-> G
```

The System Extension (`io.github.shuangxingtian.proxyvane.extension`) decides once per flow when it starts and runs alongside `NEDNSProxyProvider` to maintain an in-memory IP-to-hostname cache for domain rules and remote DNS resolution.

## Building from Source

### Requirements

- macOS 15.0 (Sequoia) or later
- Xcode 16.0 or later (universal `arm64` + `x86_64`)
- Apple Developer account + provisioning profiles for signed System Extension execution (unsigned builds can still be compiled locally for verification)

### Local Unsigned Verification Build

Create git-ignored unsigned `xcconfig` files in `MacOS/ProxyVane/` (matching `.github/workflows/build-mac.yml`) and build:

```bash
cd MacOS/ProxyVane
cat <<'EOF' > Signing-Config-app.xcconfig
PRODUCT_NAME = ProxyVane
PRODUCT_BUNDLE_IDENTIFIER = io.github.shuangxingtian.proxyvane
PRODUCT_MODULE_NAME = ProxyVane
EOF
cat <<'EOF' > Signing-Config-ext.xcconfig
PRODUCT_NAME = io.github.shuangxingtian.proxyvane.extension
PRODUCT_BUNDLE_IDENTIFIER = io.github.shuangxingtian.proxyvane.extension
PRODUCT_MODULE_NAME = ProxyVaneExtension
EOF

xcodebuild -project ProxyVane.xcodeproj \
  -scheme ProxyVane -configuration Release \
  ARCHS="arm64 x86_64" ONLY_ACTIVE_ARCH=NO \
  CODE_SIGNING_ALLOWED=NO CODE_SIGNING_REQUIRED=NO \
  CODE_SIGN_IDENTITY="" PROVISIONING_PROFILE_SPECIFIER="" DEVELOPMENT_TEAM="" \
  build
```

The built bundle is `ProxyVane.app`, including `Contents/Resources/LICENSE` and `Contents/Resources/THIRD_PARTY_NOTICES.md`.

### Signed Release & PKG Installer

1. Configure your team ID, bundle identifiers, and provisioning profiles using the templates in `MacOS/ProxyVane/proxyvane-app.xcconfig` and `MacOS/ProxyVane/proxyvane-ext.xcconfig` (see [CONTRIBUTING.md](../CONTRIBUTING.md#macos)).
2. Archive and export a signed/notarized `ProxyVane.app` into `MacOS/ProxyVane/output/`.
3. Build the universal `.pkg` installer:
   ```bash
   cd MacOS/ProxyVane
   ./build.sh
   ```
   `build.sh` verifies universal `arm64` + `x86_64` binaries, version parity (`0.1.0`), and bundled license/notice files, producing `output/ProxyVane-v0.1.0-Universal-Installer.pkg` and installing the `proxyvane` CLI launcher.

## Testing

### Logic Tests (No Signing or System Extension Required)

```bash
bash MacOS/tests/logic/run.sh
```

Compiles and runs Swift unit tests directly against the real rule matcher, DNS map, profile storage, and CLI argument/profile parsing sources.

### End-to-End Tests (Signed Build Required)

See [MacOS/tests/README.md](tests/README.md) for running `python3 MacOS/tests/pbtest.py` against an approved System Extension.

## License

MIT License — see [LICENSE](../LICENSE) and [THIRD_PARTY_NOTICES.md](../THIRD_PARTY_NOTICES.md).
