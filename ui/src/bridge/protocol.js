import { createMockBridge } from './mockBridge.js';

/**
 * Unified BridgeClient adapter.
 * Auto-detects runtime host:
 *   1) macOS WKWebView host (window.webkit.messageHandlers.proxyvane)
 *   2) Windows / Linux Tauri v2 host (window.__TAURI_INTERNALS__)
 *   3) Standalone browser preview (mockBridge)
 */
const DEFAULT_TIMEOUT_MS = 15000;
const METHOD_TIMEOUTS_MS = {
  test_proxy: 35000,
  pick_app_file: 120000,
  check_updates: 20000,
};
const MUTATING_METHOD_RE = /^(save_|update_setting|set_engine_enabled|reset_corrupted_settings|.*_profile$)/;
const RESYNC_METHOD_RE = /^(get_initial_state|refresh_engine_status)$/;

function isAuthoritativeResyncSnapshot(result) {
  return Boolean(
    result
    && typeof result === 'object'
    && result.ok !== false
    && typeof result.activeProfile === 'string'
    && result.activeProfile.length > 0
    && Array.isArray(result.rules)
    && Array.isArray(result.proxies)
    && result.routingRevision != null
  );
}

function createNativeBridge(kind, options = {}) {
  const listeners = new Set();
  const pending = new Map();
  let reqId = 1;
  let seq = 0;
  let disposed = false;
  let writeOutcomeUnknown = false;
  let writeUnknownSeq = 0;
  const defaultTimeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;

  function emitEvent(event, payload) {
    listeners.forEach((fn) => fn(event, payload));
  }

  function clearPending(id) {
    const entry = pending.get(id);
    if (!entry) return null;
    pending.delete(id);
    if (entry.timer) clearTimeout(entry.timer);
    return entry;
  }

  function dispose(reason = 'Bridge disconnected') {
    if (disposed) return;
    disposed = true;
    for (const [id, entry] of pending.entries()) {
      if (entry.timer) clearTimeout(entry.timer);
      entry.reject(new Error(reason));
      pending.delete(id);
    }
  }

  if (typeof window !== 'undefined' && typeof window.addEventListener === 'function') {
    window.addEventListener('pagehide', () => dispose('Page closed while request was pending'));
    window.addEventListener('beforeunload', () => dispose('Page unloaded while request was pending'));
  }

  // Host shells call window.__PROXYVANE_ON_MESSAGE__(msg) for responses & pushed events
  window.__PROXYVANE_ON_MESSAGE__ = (msg) => {
    if (msg.type === 'response' && pending.has(msg.id)) {
      const entry = clearPending(msg.id);
      if (!entry) return;
      if (msg.error) entry.reject(new Error(msg.error));
      else entry.resolve(msg.result);
    } else if (msg.type === 'event') {
      emitEvent(msg.event, msg.payload);
    }
  };

  async function invoke(method, params = {}) {
    if (disposed) {
      throw new Error(`${method} failed: bridge disposed`);
    }
    if (writeOutcomeUnknown && MUTATING_METHOD_RE.test(method)) {
      throw new Error('Previous write timed out with unknown outcome. Refresh state before making further changes.');
    }
    const callStartSeq = ++seq;
    const result = await send(method, params);
    if (result?.ok === false || (result == null && MUTATING_METHOD_RE.test(method))) {
      throw new Error(result?.error || result?.message || (method + ' failed'));
    }
    if (RESYNC_METHOD_RE.test(method) && callStartSeq > writeUnknownSeq && isAuthoritativeResyncSnapshot(result)) {
      writeOutcomeUnknown = false;
    }
    return result;
  }

  function send(method, params) {
    const timeoutMs = options.timeoutMs ?? METHOD_TIMEOUTS_MS[method] ?? defaultTimeoutMs;
    return new Promise((resolve, reject) => {
      const id = reqId++;
      const timer = timeoutMs > 0 ? setTimeout(() => {
        const entry = clearPending(id);
        if (!entry) return;
        const isWrite = MUTATING_METHOD_RE.test(method);
        if (isWrite) {
          writeOutcomeUnknown = true;
          writeUnknownSeq = ++seq;
          emitEvent('resync_required', { reason: `${method} timed out`, unknownWriteOutcome: true });
        }
        entry.reject(new Error(`${method} timed out after ${timeoutMs}ms${isWrite ? ' (outcome unknown; resync required)' : ''}`));
      }, timeoutMs) : null;
      pending.set(id, { resolve, reject, timer, method });

      if (kind === 'tauri') {
        try {
          Promise.resolve(window.__TAURI_INTERNALS__.invoke(`pb_${method}`, params)).then(
            (res) => {
              const entry = clearPending(id);
              if (entry) entry.resolve(res);
            },
            (err) => {
              const entry = clearPending(id);
              if (entry) entry.reject(err instanceof Error ? err : new Error(String(err)));
            },
          );
        } catch (error) {
          clearPending(id);
          reject(error instanceof Error ? error : new Error(String(error)));
        }
        return;
      }

      try {
        window.webkit.messageHandlers.proxyvane.postMessage({ id, method, params });
      } catch (error) {
        clearPending(id);
        reject(error);
      }
    });
  }

  return {
    mode: kind,
    dispose,
    isWriteOutcomeUnknown: () => writeOutcomeUnknown,
    subscribe(fn) {
      listeners.add(fn);
      return () => listeners.delete(fn);
    },
    getInitialState: () => invoke('get_initial_state'),
    refreshEngineStatus: (reconnect = false) => invoke('refresh_engine_status', { reconnect }),
    setEngineEnabled: (enabled) => invoke('set_engine_enabled', { enabled }),
    updateSetting: (key, value, expectedProfile, expectedRevision) => invoke('update_setting', {
      key,
      value,
      ...(expectedProfile != null ? { expectedProfile } : {}),
      ...(expectedRevision != null ? { expectedRevision } : {}),
    }),
    resetCorruptedSettings: () => invoke('reset_corrupted_settings'),
    switchProfile: (name) => invoke('switch_profile', { name }),
    createProfile: (name, duplicateFrom) => invoke('create_profile', { name, duplicateFrom }),
    renameProfile: (oldName, newName) => invoke('rename_profile', { oldName, newName }),
    deleteProfile: (name) => invoke('delete_profile', { name }),
    saveRules: (rules, expectedRevision, expectedProfile) => invoke('save_rules', {
      rules,
      expectedRevision,
      ...(expectedProfile != null ? { expectedProfile } : {}),
    }),
    saveProxies: (proxies, defaultProxyId, expectedRevision, expectedProfile) => invoke('save_proxies', {
      proxies,
      defaultProxyId,
      expectedRevision,
      ...(expectedProfile != null ? { expectedProfile } : {}),
    }),
    saveLogFilters: (filters, expectedProfile, expectedRevision) => invoke('save_log_filters', {
      filters,
      ...(expectedProfile != null ? { expectedProfile } : {}),
      ...(expectedRevision != null ? { expectedRevision } : {}),
    }),
    testProxy: (proxy, targetHost, targetPort, options = {}) => invoke('test_proxy', {
      proxy,
      targetHost,
      targetPort,
      checkExitIp: options.checkExitIp ?? true,
      exitIpEndpoint: options.exitIpEndpoint ?? 'https://api.ip.sb/geoip',
    }),
    listRunningApps: () => invoke('list_running_apps'),
    pickAppFile: () => invoke('pick_app_file'),
    clearConnections: () => invoke('clear_connections'),
    clearActivityLogs: () => invoke('clear_activity'),
    importProfileData: (jsonString) => invoke('import_profile', { jsonString }),
    checkUpdates: () => invoke('check_updates'),
    setWindowTheme: (theme) => invoke('set_window_theme', { theme }),
    setAppLocale: (locale) => invoke('set_app_locale', { locale }),
  };
}

export function createBridge(options = {}) {
  if (typeof window !== 'undefined') {
    if (window.webkit?.messageHandlers?.proxyvane) return createNativeBridge('macos-wkwebview', options);
    if (window.__TAURI_INTERNALS__) return createNativeBridge('tauri', options);
  }
  return createMockBridge();
}
