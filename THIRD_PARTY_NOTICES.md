# Third-Party Licenses and Notices

ProxyVane is an independent open-source project derived from [ProxyBridge](https://github.com/InterceptSuite/ProxyBridge) under the MIT License. In addition to ProxyVane's own MIT License (see [LICENSE](LICENSE)), binary distributions and platform builds incorporate or link against the following third-party open-source components.

---

## 1. Upstream Origin: ProxyBridge

- **Project**: [InterceptSuite/ProxyBridge](https://github.com/InterceptSuite/ProxyBridge)
- **License**: MIT License
- **Copyright**: Copyright (c) 2025 Anof-cyber/InterceptSuite
- **Notes**: ProxyVane preserves the full original MIT License and copyright notice in [LICENSE](LICENSE) and builds upon ProxyBridge's cross-platform packet/connection routing foundations.

---

## 2. WinDivert (Windows Kernel Driver & User-Mode DLL)

- **Project**: [WinDivert](https://reqrypt.org/windivert.html) ([github.com/basil00/WinDivert](https://github.com/basil00/WinDivert))
- **Version**: 2.2.2
- **License**: Dual-licensed under **GNU Lesser General Public License v3 (LGPLv3)** or **GNU General Public License v2 (GPLv2)**
- **Copyright**: Copyright (c) basil00
- **Compliance Notice (LGPLv3)**:
  - ProxyVane dynamically links against `WinDivert.dll` and distributes unmodified `WinDivert.dll` / `WinDivert64.sys` binaries alongside Windows releases.
  - Users may replace `WinDivert.dll` with a compatible user-modified version as permitted by LGPLv3.
  - The complete corresponding source code and full LGPLv3/GPLv2 license texts for WinDivert 2.2.2 are available at [https://github.com/basil00/WinDivert/releases/tag/v2.2.2](https://github.com/basil00/WinDivert/releases/tag/v2.2.2).
  - Parts of the Windows relay architecture were originally inspired by WinDivert's StreamDump sample ([https://reqrypt.org/samples/streamdump.html](https://reqrypt.org/samples/streamdump.html)).

---

## 3. hev-socks5-tunnel (iOS & Android Packet Stack)

- **Project**: [heiher/hev-socks5-tunnel](https://github.com/heiher/hev-socks5-tunnel)
- **License**: MIT License (includes bundled open-source libraries such as **lwIP**, licensed under BSD-3-Clause)
- **Copyright**: Copyright (c) heiher and respective contributors
- **Source**: [https://github.com/heiher/hev-socks5-tunnel](https://github.com/heiher/hev-socks5-tunnel)

---

## 4. libbpf (Linux eBPF Loader)

- **Project**: [libbpf/libbpf](https://github.com/libbpf/libbpf)
- **License**: Dual-licensed under **LGPL-2.1** or **BSD-2-Clause**
- **Source**: [https://github.com/libbpf/libbpf](https://github.com/libbpf/libbpf)

---

## 5. Desktop Shell & Mobile Libraries

- **Tauri v2 & Rust crates** (`desktop-tauri/Cargo.toml`): MIT / Apache-2.0 (see `desktop-tauri/Cargo.lock` for exact crate versions and upstream links).
- **AndroidX / Material Components** (`Android/app/build.gradle`): Apache-2.0.
