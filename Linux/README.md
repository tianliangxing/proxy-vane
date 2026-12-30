# ProxyVane for Linux

Route any Linux application through SOCKS5 proxies, HTTP CONNECT proxies, or multi-hop proxy chains with rules by process, IP/CIDR, port, protocol, and domain. Built on Linux eBPF (`cgroup2` + BTF), a systemd service (`proxyvane.service`), a native CLI (`proxyvane`), and the unified Tauri v2 desktop UI (`ProxyVaneGUI`).

See the [root README](../README.md) for overall project architecture, provenance, and cross-platform capabilities.

## Architecture & Packet Flow

ProxyVane does not capture raw packets on Linux. eBPF programs attached to the root cgroup hook socket syscalls (`connect()`, `sendmsg()`, `recvmsg()`), so the kernel makes routing decisions before packets are emitted.

```mermaid
flowchart TD
    A["Application calls connect()<br/>or sendmsg()"] --> B["eBPF hook in the kernel<br/>identifies the executable<br/>and checks rules"]
    B -->|"Direct, or no rule matched"| C["Unchanged: kernel sends traffic<br/>directly with zero relay overhead"]
    B -->|"Block"| D["connect() fails with EPERM"]
    B -->|"Proxy"| E["Destination rewritten to local relay<br/>TCP 127.0.0.1:24010 / UDP 24011;<br/>original destination saved in BPF map"]
    B -->|"Kernel cannot decide"| F["Sent to relay as 'decide':<br/>userspace rule engine decides<br/>and updates kernel map"]
    C --> N["Network and destination server"]
    E --> R["Relay reads original destination"]
    F --> R
    R --> P["Relay connects to proxy / chain<br/>SOCKS5 or HTTP CONNECT<br/>(UDP: SOCKS5 UDP ASSOCIATE)"]
    P --> S["Proxy forwards to destination"]
    S -. "reply" .-> R
    R -. "reply to app;<br/>recvmsg hook restores source address" .-> A
```

For TCP, the original destination is tracked in a BPF map keyed by client source port (`getpeername()` continues returning the real peer). For UDP, destinations are encoded in loopback addresses (`127.x.y.z`) so a single socket can reach multiple peers.

## Build from Source

### Requirements

- `x86_64` or `arm64` (`aarch64`) Linux with kernel 5.11+ (BTF and `cgroup v2`)
- Build tools: `gcc`, `make`, `clang`, `bpftool`, `curl`, `bzip2`, `pkg-config`
- For `ProxyVaneGUI` (Tauri v2): Rust toolchain (`cargo`) + WebKitGTK / GTK3 system libraries (optional; omit `cargo` to build library + CLI only)

On the first build, `build.sh` downloads checksum-verified pinned `libbpf`, `libelf` (`elfutils`), and `zlib` sources into `~/.cache/proxyvane` and links them statically so the resulting library and CLI depend only on glibc (`>= 2.34`). `Linux/tests/check_binaries.sh` audits hardening and portability flags on every build.

### Building & Installing

1. **Install build dependencies (Debian/Ubuntu):**
   ```bash
   sudo apt-get update
   sudo apt-get install build-essential gcc make clang bpftool curl bzip2 pkg-config \
       libwebkit2gtk-4.1-dev libgtk-3-dev libayatana-appindicator3-dev librsvg2-dev
   ```
   *(On Ubuntu, `bpftool` may live under `/usr/lib/linux-tools/<kernel>/bpftool`; pass `BPFTOOL=/path/to/bpftool` if not on `PATH`.)*

2. **Build:**
   ```bash
   cd Linux
   ./build.sh
   ```
   Outputs in `Linux/output/`:
   - `libproxyvane.so` — Core eBPF & relay shared library
   - `proxyvane` — CLI & daemon executable
   - `ProxyVaneGUI` — Tauri v2 desktop application (when `cargo` is installed)
   - `setup.sh`, `proxyvane.desktop`, icons, `LICENSE`, `THIRD_PARTY_NOTICES.md`

3. **Install or deploy:**
   ```bash
   sudo ./output/setup.sh
   ```
   Or build and install systemd service + desktop launcher in one step:
   ```bash
   sudo ./deploy.sh
   ```
   Desktop user profiles are stored in `$XDG_CONFIG_HOME/ProxyVane` (or `~/.config/ProxyVane`) using versioned Schema v1 JSON; systemd daemon state lives in `/etc/proxyvane`.

## Testing

### Unprivileged Unit & Parser Tests (No Root)

```bash
cd Linux/src && make test-rules BUILD_DIR=/tmp/pbt          # rule engine + DNS parser (ASan + UBSan)
bash Linux/profile/tests/run_tests.sh                       # .pbprofile parser + fuzzing (ASan + UBSan)
bash Linux/tests/run_relay_test.sh both                     # relay tests (plain + ASan/UBSan)
bash Linux/tests/e2e_checker.sh                             # proxy health checker
bash Linux/tests/setup_arch_test.sh                         # installer architecture checks
bash Linux/tests/deploy_select_test.sh                      # deploy.sh selection tests
```

### Root Kernel & Service End-to-End Tests

```bash
cd Linux/tests
sudo ./e2e.sh                                               # live eBPF kernel hooks
sudo ./e2e_domains.sh                                       # domain rules with real resolver (needs dig)
sudo ./e2e_rules.sh                                         # all rule forms + SOCKS5/HTTP/UDP
sudo ./e2e_profile.sh                                       # proxyvane --profile live datapath
sudo ./e2e_faults.sh                                        # malformed/stalled proxies & fault isolation
sudo ./e2e_udp.sh                                           # SOCKS5 UDP ASSOCIATE + IPv6
sudo ./e2e_rules_diff.sh                                    # differential fuzzing vs reference engine
sudo ./e2e_logging.sh                                       # connection log deduplication
sudo ./e2e_btrfs.sh                                         # Btrfs subvolume stat() handling
sudo ./e2e_daemon.sh                                        # IPC protocol, group ACL, boot state
sudo ./e2e_service.sh                                       # real systemd unit + crash recovery
sudo ./e2e_parity.sh                                        # sendDomain & localhost parity
sudo ./api_live.sh                                          # live rule/proxy mutation via C API
sudo BPFTOOL=$(command -v bpftool) ./e2e_security.sh        # relay loopback hand-off isolation
sudo ./churn.sh 3000                                        # live rule/proxy churn stability
sudo ./e2e_openssh.sh                                       # OpenSSH ssh -D interop
sudo ./scale.sh 10000                                       # 10,000 concurrent proxied connections
sudo ./coverage.sh                                          # line coverage (`./coverage.sh unit` needs no root)
```

For real TCP+UDP forwarding tests against [Nexus Proxy](https://github.com/InterceptSuite/nexus-proxy):

```bash
sudo NODE=$(command -v node) NEXUS_JS=/path/to/nexus-proxy/script.js ./e2e_nexus.sh
sudo NODE=$(command -v node) NEXUS_JS=/path/to/nexus-proxy/script.js PB_BIN=/usr/local/bin/proxyvane ./e2e_full.sh
```

## License

MIT License — see [LICENSE](../LICENSE) and [THIRD_PARTY_NOTICES.md](../THIRD_PARTY_NOTICES.md) (`libbpf` LGPL-2.1/BSD-2-Clause notice).
