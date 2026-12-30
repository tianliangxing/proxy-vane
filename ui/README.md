# ProxyVane Unified Frontend (`ui/`)

Zero-build, zero-dependency desktop UI shared across **macOS**, **Windows**, and **Linux**.

## Architecture

- **Pure ES Modules + CSS Design Tokens**: Zero `node_modules`, zero external CDN calls, 100% offline-ready inside native WebViews (`WKWebView`, `WebView2`, `WebKitGTK`).
- **4-Layer Direct Traffic Anti-Noise**:
  1. Default `Proxied & Blocked` segmented view with live counters (`All` / `Direct Only` one click away)
  2. `Hide System Noise` view-level toggle (default ON; never alters routing or underlying logs)
  3. `Group by App` collapsible app cards & timeline repeat collapsing (`×N`)
  4. Hover auto-freeze, explicit Pause control, and right-click rule creation
- **Instant EN / ZH i18n**: Runtime switching (`Follow System` / `简体中文` / `English`).
- **Safe Recovery & Profile Transfer**: Surfaces read-only recovery banners on corrupted configs, enforces optimistic profile-origin checks across async responses, and exports credentials redacted by default unless explicitly opted in.

## Local Browser Preview & Unit Tests

```bash
# Run frontend regression tests (Node.js built-in test runner)
node --test ui/tests/*.mjs

# Local browser preview (uses src/bridge/mockBridge.js)
cd ui
python3 -m http.server 4173
# Open http://localhost:4173
```

## Platform Shell Integration

`src/bridge/protocol.js` automatically detects the host environment:

1. **macOS (`WKWebView`)**: Uses `window.webkit.messageHandlers.proxyvane` and `window.__PROXYVANE_ON_MESSAGE__` (internal IPC bridge symbols).
2. **Windows & Linux (`Tauri v2`)**: `desktop-tauri/` serves `../ui` directly and exposes `pb_*` Rust commands bridged to `ProxyVaneSvc` Named Pipes or the Linux `proxyvane` Unix socket.
3. **Browser Preview**: Activates `src/bridge/mockBridge.js`.
