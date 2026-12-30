#!/bin/bash
# Builds the router and its logic for the Mac from the real tunnel sources and runs the checks: the unit checks
# first, then the end-to-end checks against local test proxies. No phone, no signing. Needs the Xcode command
# line tools and python3. The end-to-end part also needs ports 1080, 1081 and 8080 free and network access.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SRC="$HERE/../ProxyVane"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

clang -c "$SRC/Tunnel/SystemDNS.c" -I "$SRC/Tunnel" -o "$TMP/SystemDNS.o"
mkdir "$TMP/main"
cp "$HERE/logic_tests.swift" "$TMP/main/main.swift"

shopt -s nullglob
shared_sources=("$SRC"/Shared/*.swift)
tunnel_sources=()
for f in "$SRC"/Tunnel/*.swift; do
    base="$(basename "$f")"
    if [[ "$base" == "HevTunnel.swift" || "$base" == "PacketTunnelProvider.swift" ]]; then
        continue
    fi
    tunnel_sources+=("$f")
done

swiftc -module-cache-path "$TMP/modules" -o "$TMP/router" -lresolv -import-objc-header "$SRC/Tunnel/Tunnel-Bridging-Header.h" \
    "$TMP/main/main.swift" "$HERE/../../tests/SharedSuite.swift" "$TMP/SystemDNS.o" \
    "${shared_sources[@]}" "${tunnel_sources[@]}" 2>"$TMP/build.log" \
    || { grep -E "error:" "$TMP/build.log" | head; exit 1; }

PB_SHARED_CASES="$HERE/../../tests/shared_rule_cases.json" "$TMP/router"
if [[ ${1:-} == --contracts ]]; then exit 0; fi
python3 "$HERE/router_e2e.py" "$TMP/router"
