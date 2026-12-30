# Contributing to ProxyVane

Thank you for your interest in contributing to ProxyVane! Please take a few minutes to read this guide before opening a pull request.

## Before You Open a Pull Request

1. **Target `master`.** Fork the repository, branch from `master`, and open your pull request against `master`. Pull requests targeting other branches are closed automatically by `PR Check`.
2. **Fill in the pull request template.** Use the default template or the platform template (`?template=windows.md`, `?template=macos.md`, `?template=linux.md`) and complete every section.
3. **Link a discussed issue.** Open or comment on an existing GitHub issue and wait for a maintainer reply before investing significant implementation effort.
4. **Run local tests.** Automated CI checks do not cover kernel-driver or signed macOS System Extension behavior; include the exact local checks you ran and their output.
5. **macOS changes require local signing & testing.** Because macOS System Extensions require Apple signing and manual approval on a real Mac, macOS changes must be built, signed, and verified locally by the contributor.

All participation is governed by our [Code of Conduct](CODE_OF_CONDUCT.md). Report security vulnerabilities privately per [SECURITY.md](SECURITY.md).

---

## Development Setup

### Shared Frontend (`ui/`) & Unified Desktop Shell (`desktop-tauri/`)

- **UI tests** (Node.js built-in test runner, zero `node_modules`):
  ```bash
  node --test ui/tests/*.mjs
  ```
- **Rust controller & profile store tests** (requires Rust toolchain):
  ```bash
  cargo test --manifest-path desktop-tauri/Cargo.toml --lib --locked
  ```
- **Cross-platform rule & fallback contract vectors:**
  ```bash
  python3 tests/vectors/check --contracts --replay linux macos
  ```

### Windows

**Prerequisites:**
- Windows 10/11 (64-bit) with Visual Studio 2022+ (**Desktop development with C++**)
- Rust toolchain (`cargo`) for the Tauri v2 desktop UI (`desktop-tauri/`)
- **WinDivert 2.2.2-A** extracted to `C:\WinDivert-2.2.2-A\` ([reqrypt.org/windivert.html](https://reqrypt.org/windivert.html))
- **NSIS** + EnVar plugin (optional, for `ProxyVane-Setup-0.1.0.exe`)

**Build & Test:**
```powershell
git clone https://github.com/ShuangxingTian/proxy-vane.git
cd proxy-vane\Windows
.\compile.ps1 -NoSign
.\tests\run_tests.ps1
```

Outputs are written to `Windows\output\`: `ProxyVane.exe` (Tauri v2 UI), `ProxyVaneSvc.exe` (LocalSystem service), `ProxyVaneCore.dll` (WinDivert engine), `proxyvane-cli.exe` (CLI), `WinDivert.dll`, `WinDivert64.sys`, `LICENSE`, and `THIRD_PARTY_NOTICES.md`.

On macOS/Linux hosts you can also run the Windows HTTP CONNECT host shim tests:
```bash
bash Windows/tests/run_http_connect_host.sh
```

See [Windows/README.md](Windows/README.md) for architecture and real-driver E2E instructions.

### Linux

**Prerequisites (Debian/Ubuntu):**
```bash
sudo apt-get update
sudo apt-get install build-essential gcc make clang bpftool curl bzip2 pkg-config \
    libwebkit2gtk-4.1-dev libgtk-3-dev libayatana-appindicator3-dev librsvg2-dev
```
*(Install Rust/`cargo` to also build `ProxyVaneGUI`. On Ubuntu, set `BPFTOOL=/usr/lib/linux-tools/<kernel>/bpftool` if `bpftool` is not on `PATH`.)*

**Build & Unprivileged Tests:**
```bash
cd Linux
WERROR=1 ./build.sh

cd src && make test-rules BUILD_DIR=/tmp/pbt
bash ../profile/tests/run_tests.sh
bash ../tests/run_relay_test.sh both
bash ../tests/setup_arch_test.sh
bash ../tests/deploy_select_test.sh
```

See [Linux/README.md](Linux/README.md) for root kernel/service E2E tests and deployment.

### macOS

**Prerequisites:**
- macOS 15.0+ and Xcode 16.0+ (universal `arm64` + `x86_64`)
- Apple Developer account and provisioning profiles for signed System Extension execution

**Unsigned Verification Build & Logic Tests (No Signing Required):**
```bash
bash MacOS/tests/logic/run.sh
```
See [MacOS/README.md](MacOS/README.md#local-unsigned-verification-build) for creating git-ignored `Signing-Config-{app,ext}.xcconfig` files and running an unsigned universal `xcodebuild`.

**Local Signing Configuration:**
1. Copy the templates into git-ignored `Signing-Config-*.xcconfig` files under `MacOS/ProxyVane/`:
   ```bash
   cd MacOS/ProxyVane
   cp proxyvane-app.xcconfig Signing-Config-app.xcconfig
   cp proxyvane-ext.xcconfig Signing-Config-ext.xcconfig
   ```
2. Set your own `DEVELOPMENT_TEAM`, provisioning profile names, and local bundle identifiers/app group. Do **not** commit local signing or bundle-identifier changes in pull requests.
3. Export a Release archive to `MacOS/ProxyVane/output/ProxyVane.app` and run `./build.sh` to package `ProxyVane-v0.1.0-Universal-Installer.pkg`.
4. Run `python3 MacOS/tests/pbtest.py` against your signed build (see [MacOS/tests/README.md](MacOS/tests/README.md)).

---

## Release Process

ProxyVane splits release builds so every platform finishes quickly without waiting on congested GitHub Actions macOS runners:

1. **Windows & Linux (GitHub Actions — automatic on tag push):**
   - Ensure versions match across `desktop-tauri/Cargo.toml`, `MacOS/ProxyVane/build.sh`, `MacOS/ProxyVane/ProxyVane.xcodeproj/project.pbxproj`, and `iOS/project.yml`.
   - Create and push an annotated version tag:
     ```bash
     git tag -a v0.1.0 -m "ProxyVane v0.1.0"
     git push origin v0.1.0
     ```
   - `.github/workflows/release.yml` automatically creates the Draft Release and uploads `ProxyVane-Setup-<ver>.exe`, `ProxyVane-Linux-x64-v<ver>.tar.gz`, and `ProxyVane-Linux-arm64-v<ver>.tar.gz` (~5–8 min). *(GitHub `macos-15` builds remain opt-in only via `workflow_dispatch` with `build_macos=true`.)*

2. **macOS & iOS (Local Xcode — fast, deterministic):**
   - Prerequisites on your Mac: Xcode (with macOS + iOS SDKs), `xcodegen` (`PATH` or `~/.local/bin/xcodegen`), and authenticated `gh` CLI.
   - Build both macOS Universal (`.zip`) and iOS unsigned (`.ipa`) locally, upload them to the Release, clean local archives, and publish the Release directly:
     ```bash
     scripts/release-apple-local.sh --tag v0.1.0 --upload --cleanup-artifact --publish
     ```
   - Individual platform helpers are also available:
     - macOS only (with optional local ad-hoc self-signed install to `/Applications/ProxyVane.app`):
       ```bash
       MacOS/scripts/release-local.sh --tag v0.1.0 --upload --install-selfsigned --cleanup-artifact
       ```
     - iOS only:
       ```bash
       iOS/scripts/release-local.sh --tag v0.1.0 --upload --cleanup-artifact
       ```

---

## Pull Request Templates & Automated Checks

| Platform | Template | Query Parameter |
| --- | --- | --- |
| Default / cross-platform | `.github/PULL_REQUEST_TEMPLATE.md` | *(default)* |
| Windows | `.github/PULL_REQUEST_TEMPLATE/windows.md` | `?template=windows.md` |
| macOS | `.github/PULL_REQUEST_TEMPLATE/macos.md` | `?template=macos.md` |
| Linux | `.github/PULL_REQUEST_TEMPLATE/linux.md` | `?template=linux.md` |

The `PR Check` workflow validates that PRs from external contributors target `master`, fill in the description and test fields (plus signing/testing details when touching `MacOS/`), and reference a previously discussed issue.

## Engineering & Coding Standards

- **Correctness & simplicity first:** Prefer flat control flow, early returns, explicit bounds/type validation at I/O boundaries, and deterministic resource cleanup over speculative abstractions.
- **No silent corruption or bypasses:** Validate inputs before mutating state or disk; never silently swallow parse/IPC errors or overwrite corrupted user configs.
- **Warning-clean builds:** Keep C (`WERROR=1` / `/W4`), Rust (`cargo test` with zero warnings), and Swift builds clean.
- **Tests with every behavioral fix:** Add a focused regression test (unit, vector, or contract test) reproducing the bug before/with the fix.
- **AI-assisted contributions:** Welcome when thoroughly understood, kept concise, and verified with the platform test suites.
- **Commit messages:** Use clear, scoped summaries (`feat:`, `fix:`, `refactor:`, `test:`, `docs:`, `chore:`).

## License

By contributing to ProxyVane, you agree that your contributions will be licensed under the [MIT License](LICENSE).
