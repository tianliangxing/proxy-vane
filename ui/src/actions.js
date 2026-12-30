// Pure, DOM-free action controller shared between main.js (browser/WebView)
// and automated regression tests (jsc / Node).
// Routing mutations are serialized so overlapping saves cannot clobber newer state.
import { proxyDisplayName, uid } from './utils.js';

export const MAX_QUEUED_CONNS = 2000;
export const TEST_ALL_CONCURRENCY = 4;

export function appendBoundedQueue(queue, items, max = MAX_QUEUED_CONNS) {
  if (!Array.isArray(items) || items.length === 0) return queue;
  const next = queue.concat(items);
  return next.length > max ? next.slice(next.length - max) : next;
}

export function getProxyUdpState(proxy) {
  if (!proxy || proxy.type !== 'socks5') return 'unsupported';
  const h = proxy.health;
  if (!h) return 'untested';
  if (h.udpStatus === 'verified' || h.udpStatus === 'associated' || h.udpStatus === 'failed' || h.udpStatus === 'unsupported' || h.udpStatus === 'untested') {
    return h.udpStatus;
  }
  return h.udpSupported ? 'associated' : 'failed';
}

export function extractErrorMessage(err) {
  if (!err) return 'Unknown error';
  if (typeof err === 'string') return err;
  return err.message || String(err);
}

export function isErrorPayload(res) {
  return Boolean(res && typeof res === 'object' && res.ok === false);
}

export function applyEnginePatch(store, res) {
  if (!res || typeof res !== 'object') return;
  if (res.routingRevision < store.routingRevision) return;
  if (res.routingRevision != null) store.routingRevision = res.routingRevision;
  if ('engineEnabled' in res) store.engineEnabled = Boolean(res.engineEnabled);
  if ('engineConnected' in res) store.engineConnected = Boolean(res.engineConnected);
  if ('engineError' in res) store.engineError = res.engineError ?? null;
  if ('errorStage' in res) store.errorStage = res.errorStage ?? null;
  if ('errorCode' in res) store.errorCode = res.errorCode ?? null;
  if ('engineStatus' in res && res.engineStatus) {
    store.engineStatus = res.engineStatus;
  } else if ('engineEnabled' in res) {
    store.engineStatus = res.engineEnabled ? 'running' : 'stopped';
  }
}

export function applyProfileState(store, res) {
  if (!res || typeof res !== 'object') return;
  if (res.routingRevision < store.routingRevision) return;
  // A native menu command can change the active profile independently of the editor.
  if (res.activeProfile && res.activeProfile !== store.activeProfile) {
    store.profileEpoch = (store.profileEpoch ?? 0) + 1;
    store.inspector = null;
    store.selectedRuleIds?.clear();
  }
  if (res.rules && res.routingRevision == null) store.routingRevision = (store.routingRevision ?? 0) + 1;
  Object.assign(store, res);
  applyEnginePatch(store, res);
}

export function createActions({
  bridge,
  store,
  t,
  showToast = () => {},
  updateSidebar = () => {},
  syncWindowTheme = () => {},
  syncAppLocale = () => {},
  downloadJson = () => {},
  copyText = () => {},
  openProfilePopover = () => {},
  openAppPickerModal = () => {},
  openTemplatesModal = () => {},
  openSimulatorModal = () => {},
}) {
  // Serialize routing-changing mutations (save/toggle/delete/reorder/profile switch/engine toggle)
  // so rapid or overlapping user actions always execute in FIFO order against latest state.
  let routingChain = Promise.resolve();
  const proxyTestTokens = new Map();
  let nextProxyTestToken = 1;
  let activeTestAllToken = 0;

  function proxyFingerprint(p) {
    if (!p) return '';
    const chain = Array.isArray(p.chain) ? p.chain.join(',') : '';
    return `${p.type || ''}|${p.host || ''}|${p.port ?? ''}|${p.username || ''}|${p.password || ''}|${Boolean(p.sendDomain)}|${chain}`;
  }

  function effectiveProxyFingerprint(p, list = store.proxies) {
    const base = proxyFingerprint(p);
    if (!p || String(p.type || '').toLowerCase() !== 'chain') return base;
    const hops = Array.isArray(p.chain) ? p.chain : [];
    const hopFps = hops.map((hid) => {
      const hop = list.find((x) => x.id === hid);
      return hop ? proxyFingerprint(hop) : `<missing:${hid}>`;
    });
    return `${base}||hops:[${hopFps.join(';')}]`;
  }

  function proxyMatchesFingerprint(id, fp) {
    const cur = store.proxies.find((x) => x.id === id);
    return Boolean(cur && effectiveProxyFingerprint(cur, store.proxies) === fp);
  }

  function captureOrigin(explicitOrigin = null) {
    if (explicitOrigin && typeof explicitOrigin === 'object' && explicitOrigin.activeProfile != null) {
      return {
        activeProfile: explicitOrigin.activeProfile,
        profileEpoch: explicitOrigin.profileEpoch ?? 0,
      };
    }
    return {
      activeProfile: store.activeProfile,
      profileEpoch: store.profileEpoch ?? 0,
    };
  }

  function isSameOrigin(origin) {
    if (!origin) return true;
    return store.activeProfile === origin.activeProfile
      && (store.profileEpoch ?? 0) === origin.profileEpoch;
  }

  function abortIfStaleOrigin(origin) {
    if (isSameOrigin(origin)) return false;
    store.savingRouting = false;
    showToast(t('toast.routingChanged'));
    store.notify('all');
    return true;
  }

  function serializeRouting(fn) {
    const run = routingChain.then(fn, fn);
    routingChain = run.catch(() => {});
    return run;
  }

  async function commitRouting(send, patch, origin = null) {
    const originSnap = captureOrigin(origin);
    const expected = store.routingRevision ?? 0;
    const expectedProfile = store.activeProfile;
    const result = await send(expected, expectedProfile);
    if (!isSameOrigin(originSnap)) return false;
    if (isErrorPayload(result)) throw new Error(result.error);
    const revision = result?.routingRevision ?? expected + 1;
    if (revision < store.routingRevision) throw new Error(t('toast.routingChanged'));
    Object.assign(store, patch, { routingRevision: revision });
    if (result?.routingPending) showToast(t('toast.routingPending'));
    return true;
  }

  function saveRules(rules, origin = null) {
    return commitRouting((rev, prof) => bridge.saveRules(rules, rev, prof), { rules }, origin);
  }

  function saveProxies(proxies, defaultProxyId, origin = null) {
    const wireProxies = proxies.map(({ health, ...rest }) => rest);
    return commitRouting((rev, prof) => bridge.saveProxies(wireProxies, defaultProxyId, rev, prof), { proxies, defaultProxyId }, origin);
  }

  function showUndoToast(message, onUndo) {
    const { activeProfile, routingRevision } = store;
    const profileEpoch = store.profileEpoch ?? 0;
    showToast(message, {
      actionLabel: t('common.undo'),
      onAction: () => serializeRouting(async () => {
        try {
          if (store.activeProfile !== activeProfile
            || (store.profileEpoch ?? 0) !== profileEpoch
            || store.routingRevision !== routingRevision) {
            showToast(t('toast.routingChanged'));
            return;
          }
          await onUndo();
          showToast(t('toast.restored'));
        } catch (err) {
          showToast(t('toast.saveFailed', { error: extractErrorMessage(err) }));
        }
        store.notify('all');
      }),
    });
  }

  const actions = {
    navigate(navId) {
      store.activeNav = navId;
      store.inspector = null;
      store.notify('all');
    },

    closeInspector() {
      store.inspector = null;
      store.selectedConnId = null;
      store.notify('all');
    },

    toggleSidebar() {
      store.sidebarExpanded = !store.sidebarExpanded;
      store.persistPrefs?.();
      updateSidebar();
    },

    setLanguage(pref) {
      store.language = pref;
      store.persistPrefs?.();
      store.applyAppearance?.();
      syncAppLocale();
      store.notify('all');
    },

    setTheme(pref) {
      store.theme = pref;
      store.persistPrefs?.();
      store.applyAppearance?.();
      syncWindowTheme(pref);
      store.notify('all');
    },

    setAccent(pref) {
      store.accent = pref;
      store.persistPrefs?.();
      store.applyAppearance?.();
      store.notify('all');
    },

    showToast(msg, opts) {
      showToast(msg, opts);
    },

    toggleEngine() {
      return serializeRouting(async () => {
        const prevStatus = store.engineStatus;
        const prevEnabled = store.engineEnabled;
        const prevError = store.engineError;
        const next = !store.engineEnabled;
        if (next) {
          store.engineStatus = 'starting';
          store.notify('all');
        }
        try {
          const res = await bridge.setEngineEnabled(next);
          if (isErrorPayload(res)) throw new Error(res.error);
          applyEnginePatch(store, res);
        } catch (err) {
          const message = extractErrorMessage(err);
          store.engineStatus = prevStatus === 'starting'
            ? 'failed'
            : (store.engineConnected === false ? 'disconnected' : 'failed');
          store.engineEnabled = prevEnabled;
          store.engineError = message || prevError;
          showToast(t('toast.actionFailed', { error: message }));
        }
        store.notify('all');
      });
    },

    refreshEngineStatus(reconnect = false) {
      return serializeRouting(async () => {
        if (!bridge.refreshEngineStatus) return;
        if (reconnect) {
          store.engineStatus = 'starting';
          store.notify('all');
        }
        try {
          const res = await bridge.refreshEngineStatus(reconnect);
          if (isErrorPayload(res)) throw new Error(res.error);
          applyProfileState(store, res);
        } catch (err) {
          const message = extractErrorMessage(err);
          store.engineStatus = 'disconnected';
          store.engineConnected = false;
          store.engineEnabled = false;
          store.engineError = message;
          showToast(t('toast.actionFailed', { error: message }));
        }
        store.notify('all');
      });
    },

    updateSetting(key, value) {
      const profileScoped = key === 'dnsEnabled' || key === 'trafficLogging' || key === 'autoClearLogs';
      const origin = profileScoped ? captureOrigin() : null;
      return serializeRouting(async () => {
        if (profileScoped && abortIfStaleOrigin(origin)) return;
        const prev = store[key];
        const prevPendingApproval = store.runAtStartupPendingApproval;
        try {
          const res = profileScoped
            ? await bridge.updateSetting(key, value, store.activeProfile, store.routingRevision ?? 0)
            : await bridge.updateSetting(key, value);
          if (profileScoped && !isSameOrigin(origin)) return;
          if (isErrorPayload(res)) throw new Error(res.error);
          if (key === 'runAtStartup') {
            if (res && (res.requiresApproval === true || res.status === 'requiresApproval')) {
              store.runAtStartup = false;
              store.runAtStartupPendingApproval = true;
              showToast(t('settings.startupNeedsApproval'));
            } else {
              store.runAtStartup = res && 'runAtStartup' in res ? Boolean(res.runAtStartup) : Boolean(value);
              store.runAtStartupPendingApproval = false;
            }
          } else {
            store[key] = value;
          }
        } catch (err) {
          if (profileScoped && !isSameOrigin(origin)) return;
          store[key] = prev;
          if (key === 'runAtStartup') store.runAtStartupPendingApproval = prevPendingApproval;
          showToast(t('toast.saveFailed', { error: extractErrorMessage(err) }));
        }
        store.notify('all');
      });
    },

    resetCorruptedSettings() {
      return serializeRouting(async () => {
        if (!bridge.resetCorruptedSettings) return;
        try {
          const res = await bridge.resetCorruptedSettings();
          if (!res || isErrorPayload(res)) {
            throw new Error(res?.error || 'Failed to reset settings');
          }
          applyProfileState(store, res);
          store.settingsReadOnly = Boolean(res.settingsReadOnly);
          showToast(t('toast.settingsReset'));
        } catch (err) {
          showToast(t('toast.actionFailed', { error: extractErrorMessage(err) }));
        }
        store.notify('all');
      });
    },

    toggleHideSystemNoise() {
      store.hideSystemNoise = !store.hideSystemNoise;
      store.persistPrefs?.();
      store.notify('all');
    },

    muteProcessInView(processName) {
      if (!store.mutedProcesses.includes(processName)) {
        store.mutedProcesses = [...store.mutedProcesses, processName];
        store.persistPrefs?.();
      }
      store.hideSystemNoise = true;
      showToast(t('toast.mutedProcess', { name: processName }));
      store.notify('all');
    },

    unmuteProcessInView(processName) {
      store.mutedProcesses = store.mutedProcesses.filter((p) => p !== processName);
      store.persistPrefs?.();
      store.notify('all');
    },

    // Profiles
    openProfilePopover(rect) { openProfilePopover(rect, actions); },

    switchProfile(name) {
      return serializeRouting(async () => {
        try {
          const prevProfile = store.activeProfile;
          const res = await bridge.switchProfile(name);
          if (!res || isErrorPayload(res)) {
            throw new Error(res?.error || `Failed to switch profile to ${name}`);
          }
          applyProfileState(store, res);
          if (store.activeProfile === prevProfile) {
            store.profileEpoch = (store.profileEpoch ?? 0) + 1;
          }
          store.selectedRuleIds.clear();
          store.inspector = null;
          showToast(t('toast.profileSwitched', { name }));
        } catch (err) {
          showToast(t('toast.actionFailed', { error: extractErrorMessage(err) }));
        }
        store.notify('all');
      });
    },

    createProfile(name, duplicateFrom = null) {
      return serializeRouting(async () => {
        try {
          const prevProfile = store.activeProfile;
          const res = await bridge.createProfile(name, duplicateFrom);
          if (!res || isErrorPayload(res)) {
            throw new Error(res?.error || `Failed to create profile ${name}`);
          }
          applyProfileState(store, res);
          if (store.activeProfile === prevProfile) {
            store.profileEpoch = (store.profileEpoch ?? 0) + 1;
          }
          store.selectedRuleIds.clear();
        } catch (err) {
          showToast(t('toast.actionFailed', { error: extractErrorMessage(err) }));
        }
        store.notify('all');
      });
    },

    deleteProfile(name) {
      return serializeRouting(async () => {
        try {
          const prevProfile = store.activeProfile;
          const res = await bridge.deleteProfile(name);
          if (!res || isErrorPayload(res)) {
            throw new Error(res?.error || `Failed to delete profile ${name}`);
          }
          applyProfileState(store, res);
          if (store.activeProfile === prevProfile) {
            store.profileEpoch = (store.profileEpoch ?? 0) + 1;
          }
          store.selectedRuleIds.clear();
        } catch (err) {
          showToast(t('toast.actionFailed', { error: extractErrorMessage(err) }));
        }
        store.notify('all');
      });
    },

    importProfileJson(jsonString) {
      return serializeRouting(async () => {
        if (!bridge.importProfileData) {
          showToast(t('toast.actionFailed', { error: 'Profile import is unavailable on this host' }));
          return;
        }
        try {
          const prevProfile = store.activeProfile;
          const res = await bridge.importProfileData(jsonString);
          if (!res || isErrorPayload(res)) {
            throw new Error(res?.error || 'Failed to import profile');
          }
          applyProfileState(store, res);
          if (store.activeProfile === prevProfile) {
            store.profileEpoch = (store.profileEpoch ?? 0) + 1;
          }
          store.selectedRuleIds.clear();
          store.inspector = null;
          showToast(t('toast.profileImported', { name: store.activeProfile }));
        } catch (err) {
          showToast(t('toast.actionFailed', { error: extractErrorMessage(err) }));
        }
        store.notify('all');
      });
    },

    exportActiveProfile(options = {}) {
      const includeCredentials = options.includeCredentials === true;
      const cleanProxies = store.proxies.map(({ health, username, password, ...rest }) => {
        if (includeCredentials) {
          return {
            ...rest,
            ...(username !== undefined ? { username } : {}),
            ...(password !== undefined ? { password } : {}),
          };
        }
        return { ...rest, username: '', password: '' };
      });
      const hasCredentials = includeCredentials && cleanProxies.some(
        (p) => Boolean((p.username && String(p.username).length > 0) || (p.password && String(p.password).length > 0))
      );
      downloadJson(`${store.activeProfile}.proxyvane.json`, {
        schemaVersion: 1,
        name: store.activeProfile,
        proxies: cleanProxies,
        defaultProxyId: store.defaultProxyId ?? null,
        rules: store.rules,
        dnsEnabled: store.dnsEnabled,
        trafficLogging: store.trafficLogging,
        autoClearLogs: store.autoClearLogs,
        logFilters: store.logFilters,
      });
      showToast(hasCredentials ? t('toast.exportedWithCredentials') : t('toast.exported'));
    },

    // Connections
    selectConnection(id) {
      store.selectedConnId = id;
      store.inspector = { type: 'connection', id };
      store.notify('all');
    },

    togglePauseConnections() {
      store.connPaused = !store.connPaused;
      if (!store.connPaused && store.connQueued.length > 0) {
        this.flushQueuedConnections();
      } else {
        store.notify('view');
      }
    },

    flushQueuedConnections() {
      if (store.connQueued.length === 0) return;
      store.connections = [...store.connections, ...store.connQueued].slice(store.autoClearLogs ? -500 : -4000);
      store.connQueued = [];
      store.notify('connections');
    },

    async clearConnections() {
      const snapshotConnIds = new Set((store.connections || []).map((c) => c.id));
      const snapshotQueuedIds = new Set((store.connQueued || []).map((c) => c.id));
      try {
        if (bridge.clearConnections) {
          const res = await bridge.clearConnections();
          if (isErrorPayload(res)) throw new Error(res.error);
        }
        // Remove only entries that existed before clear confirmation; preserve newly arrived logs even in a full bounded queue.
        store.connections = (store.connections || []).filter((c) => !snapshotConnIds.has(c.id));
        if (Array.isArray(store.connQueued)) {
          store.connQueued = store.connQueued.filter((c) => !snapshotQueuedIds.has(c.id));
        }
        if (store.inspector?.type === 'connection' && snapshotConnIds.has(store.inspector.id)) {
          store.inspector = null;
        }
      } catch (err) {
        showToast(t('toast.actionFailed', { error: extractErrorMessage(err) }));
      }
      store.notify('all');
    },

    copyConnectionText(c) {
      const line = `[${c.timestamp}] [${c.protocol}] ${c.process} -> ${c.destination}:${c.port} -> ${c.routeLabel}`;
      copyText(line);
      showToast(t('common.copied'));
    },

    copyAllConnections(list) {
      const text = list.map((c) => `[${c.timestamp}] [${c.protocol}] ${c.process} -> ${c.destination}:${c.port} -> ${c.routeLabel}`).join('\n');
      copyText(text);
      showToast(t('common.copied'));
    },

    openLogFiltersDrawer() {
      store.inspector = { type: 'logFilters', origin: captureOrigin() };
      store.notify('inspector');
    },

    updateLogFilters(filters) {
      const origin = captureOrigin(store.inspector?.type === 'logFilters' ? store.inspector.origin : null);
      return serializeRouting(async () => {
        if (abortIfStaleOrigin(origin)) return;
        const prev = store.logFilters;
        try {
          const res = await bridge.saveLogFilters(filters, store.activeProfile, store.routingRevision ?? 0);
          if (!isSameOrigin(origin)) return;
          if (isErrorPayload(res)) throw new Error(res.error);
          store.logFilters = filters;
        } catch (err) {
          if (!isSameOrigin(origin)) return;
          store.logFilters = prev;
          showToast(t('toast.saveFailed', { error: extractErrorMessage(err) }));
        }
        store.notify('all');
      });
    },

    quickRuleFromConnection(conn, action) {
      const origin = captureOrigin();
      return serializeRouting(async () => {
        if (abortIfStaleOrigin(origin)) return;
        const newRule = {
          id: uid(),
          name: `${conn.process.replace(/^com\.[^.]+\./, '')} (${action === 'DEFAULT' ? 'Proxy' : action})`,
          processNames: conn.process,
          targetHosts: '*',
          targetPorts: '*',
          protocol: 'BOTH',
          action,
          enabled: true,
          includeLocalhost: false,
        };
        const prevRules = store.rules;
        const nextRules = [newRule, ...prevRules];
        try {
          const committed = await saveRules(nextRules, origin);
          if (!committed || !isSameOrigin(origin)) return;
          showToast(t('toast.ruleCreated', { name: newRule.name }));
        } catch (err) {
          if (!isSameOrigin(origin)) return;
          showToast(t('toast.saveFailed', { error: extractErrorMessage(err) }));
        }
        store.notify('all');
      });
    },

    openRuleEditorFromConnection(conn) {
      store.activeNav = 'rules';
      store.inspector = {
        type: 'rule',
        id: null,
        origin: captureOrigin(),
        draft: {
          id: uid(),
          name: conn.process.replace(/^com\.[^.]+\./, ''),
          processNames: conn.process,
          targetHosts: conn.destination,
          targetPorts: String(conn.port),
          protocol: conn.protocol || 'TCP',
          action: store.proxies.length ? 'DEFAULT' : 'DIRECT',
          enabled: true,
          includeLocalhost: false,
          showAdvanced: false,
        },
      };
      store.notify('all');
    },

    // Rules
    openRuleEditor(ruleId) {
      store.inspector = { type: 'rule', id: ruleId, origin: captureOrigin() };
      store.notify('all');
    },

    saveRule(rule) {
      const origin = captureOrigin(store.inspector?.type === 'rule' ? store.inspector.origin : null);
      return serializeRouting(async () => {
        if (abortIfStaleOrigin(origin)) return;
        const nextRules = [...store.rules];
        const idx = nextRules.findIndex((r) => r.id === rule.id);
        if (idx >= 0) nextRules[idx] = rule;
        else nextRules.push(rule);
        store.savingRouting = true;
        if (store.inspector) {
          store.inspector.saving = true;
          store.inspector.error = null;
        }
        store.notify('inspector');
        try {
          const committed = await saveRules(nextRules, origin);
          store.savingRouting = false;
          if (!committed || !isSameOrigin(origin)) {
            store.notify('all');
            return;
          }
          store.inspector = null;
          showToast(t('toast.ruleSaved'));
        } catch (err) {
          const message = extractErrorMessage(err);
          store.savingRouting = false;
          if (!isSameOrigin(origin)) {
            store.notify('all');
            return;
          }
          if (store.inspector) {
            store.inspector.saving = false;
            store.inspector.error = message;
          }
          showToast(t('toast.saveFailed', { error: message }));
        }
        store.notify('all');
      });
    },

    toggleRule(id) {
      const origin = captureOrigin();
      return serializeRouting(async () => {
        if (abortIfStaleOrigin(origin)) return;
        const prevRules = [...store.rules];
        const nextRules = prevRules.map((r) => r.id === id ? { ...r, enabled: !r.enabled } : r);
        try {
          const committed = await saveRules(nextRules, origin);
          if (!committed || !isSameOrigin(origin)) return;
        } catch (err) {
          if (!isSameOrigin(origin)) return;
          showToast(t('toast.saveFailed', { error: extractErrorMessage(err) }));
        }
        store.notify('all');
      });
    },

    deleteRule(id) {
      const origin = captureOrigin();
      return serializeRouting(async () => {
        if (abortIfStaleOrigin(origin)) return;
        const prevRules = [...store.rules];
        const nextRules = prevRules.filter((r) => r.id !== id);
        try {
          const committed = await saveRules(nextRules, origin);
          if (!committed || !isSameOrigin(origin)) return;
          store.selectedRuleIds.delete(id);
          if (store.inspector?.type === 'rule' && store.inspector?.id === id) store.inspector = null;
          showUndoToast(t('toast.ruleDeleted'), async () => {
            await saveRules(prevRules);
          });
        } catch (err) {
          if (!isSameOrigin(origin)) return;
          showToast(t('toast.saveFailed', { error: extractErrorMessage(err) }));
        }
        store.notify('all');
      });
    },

    reorderRules(fromId, toId) {
      const origin = captureOrigin();
      return serializeRouting(async () => {
        if (abortIfStaleOrigin(origin)) return;
        const prevRules = [...store.rules];
        const list = [...prevRules];
        const fromIdx = list.findIndex((r) => r.id === fromId);
        const toIdx = list.findIndex((r) => r.id === toId);
        if (fromIdx < 0 || toIdx < 0) return;
        const [moved] = list.splice(fromIdx, 1);
        list.splice(toIdx, 0, moved);
        try {
          const committed = await saveRules(list, origin);
          if (!committed || !isSameOrigin(origin)) return;
        } catch (err) {
          if (!isSameOrigin(origin)) return;
          showToast(t('toast.saveFailed', { error: extractErrorMessage(err) }));
        }
        store.notify('all');
      });
    },

    batchToggleRules(enabled) {
      const origin = captureOrigin();
      return serializeRouting(async () => {
        if (abortIfStaleOrigin(origin)) return;
        const prevRules = [...store.rules];
        const nextRules = prevRules.map((r) => store.selectedRuleIds.has(r.id) ? { ...r, enabled } : r);
        try {
          const committed = await saveRules(nextRules, origin);
          if (!committed || !isSameOrigin(origin)) return;
        } catch (err) {
          if (!isSameOrigin(origin)) return;
          showToast(t('toast.saveFailed', { error: extractErrorMessage(err) }));
        }
        store.notify('all');
      });
    },

    batchDeleteRules() {
      const origin = captureOrigin();
      return serializeRouting(async () => {
        if (abortIfStaleOrigin(origin)) return;
        const prevRules = [...store.rules];
        const count = store.selectedRuleIds.size;
        const nextRules = prevRules.filter((r) => !store.selectedRuleIds.has(r.id));
        try {
          const committed = await saveRules(nextRules, origin);
          if (!committed || !isSameOrigin(origin)) return;
          store.selectedRuleIds.clear();
          showUndoToast(t('toast.rulesBatchDeleted', { count }), async () => {
            await saveRules(prevRules);
          });
        } catch (err) {
          if (!isSameOrigin(origin)) return;
          showToast(t('toast.saveFailed', { error: extractErrorMessage(err) }));
        }
        store.notify('all');
      });
    },

    exportAllRules() {
      downloadJson('ProxyVane-Rules.json', store.rules);
      showToast(t('toast.exported'));
    },

    exportSelectedRules() {
      const selected = store.rules.filter((r) => store.selectedRuleIds.has(r.id));
      downloadJson('ProxyVane-Rules.json', selected);
      showToast(t('toast.exported'));
    },

    async importRulesFile(file) {
      const origin = captureOrigin();
      try {
        const text = await file.text();
        const parsed = JSON.parse(text);
        if (!Array.isArray(parsed)) return;
        const normalized = parsed.map((r) => ({
          id: uid(),
          name: r.name || '',
          processNames: r.processNames || '*',
          targetHosts: r.targetHosts || '*',
          targetPorts: r.targetPorts || '*',
          protocol: r.protocol || 'TCP',
          action: r.action || 'DIRECT',
          enabled: r.enabled ?? true,
          includeLocalhost: Boolean(r.includeLocalhost),
        }));
        await serializeRouting(async () => {
          if (abortIfStaleOrigin(origin)) return;
          const prevRules = [...store.rules];
          const nextRules = [...prevRules, ...normalized];
          const committed = await saveRules(nextRules, origin);
          if (!committed || !isSameOrigin(origin)) return;
          showToast(t('toast.ruleSaved'));
          store.notify('all');
        });
      } catch (err) {
        if (!isSameOrigin(origin)) return;
        showToast(t('toast.saveFailed', { error: extractErrorMessage(err) }));
      }
    },

    addTemplateRule(tplRule) {
      const origin = captureOrigin();
      return serializeRouting(async () => {
        if (abortIfStaleOrigin(origin)) return;
        const prevRules = [...store.rules];
        const newRule = { ...tplRule, id: uid() };
        const nextRules = [...prevRules, newRule];
        try {
          const committed = await saveRules(nextRules, origin);
          if (!committed || !isSameOrigin(origin)) return;
          showToast(t('toast.templateAdded', { name: newRule.name }));
        } catch (err) {
          if (!isSameOrigin(origin)) return;
          showToast(t('toast.saveFailed', { error: extractErrorMessage(err) }));
        }
        store.notify('all');
      });
    },

    openTemplatesModal() { openTemplatesModal(actions); },
    openSimulatorModal() { openSimulatorModal(); },
    openAppPickerModal(onConfirm) { openAppPickerModal(actions, onConfirm); },
    listRunningApps() { return bridge.listRunningApps(); },
    pickAppFile() { return bridge.pickAppFile?.(); },

    // Proxies & Chains
    openProxyEditor(id) {
      store.inspector = { type: 'proxy', id, origin: captureOrigin() };
      store.notify('all');
    },

    openChainEditor(id) {
      store.inspector = { type: 'chain', id, origin: captureOrigin() };
      store.notify('all');
    },

    saveProxy(proxy) {
      const origin = captureOrigin(
        (store.inspector?.type === 'proxy' || store.inspector?.type === 'chain') ? store.inspector.origin : null
      );
      return serializeRouting(async () => {
        if (abortIfStaleOrigin(origin)) return;
        const prevProxies = [...store.proxies];
        const prevDefaultId = store.defaultProxyId;
        const candidateProxies = [...prevProxies];
        let nextDefaultId = prevDefaultId;
        const idx = candidateProxies.findIndex((p) => p.id === proxy.id);
        if (idx >= 0) {
          candidateProxies[idx] = proxy;
        } else {
          candidateProxies.push(proxy);
          if (!nextDefaultId) nextDefaultId = proxy.id;
        }
        // R08: invalidate cached health for any proxy or chain whose effective (transitive) fingerprint changed.
        const prevFps = new Map(prevProxies.map((p) => [p.id, effectiveProxyFingerprint(p, prevProxies)]));
        const nextProxies = candidateProxies.map((p) => {
          const oldFp = prevFps.get(p.id);
          const newFp = effectiveProxyFingerprint(p, candidateProxies);
          if (oldFp !== undefined && oldFp !== newFp) {
            return { ...p, health: null };
          }
          return p;
        });
        store.savingRouting = true;
        if (store.inspector) {
          store.inspector.saving = true;
          store.inspector.error = null;
        }
        store.notify('inspector');
        try {
          const committed = await saveProxies(nextProxies, nextDefaultId, origin);
          store.savingRouting = false;
          if (!committed || !isSameOrigin(origin)) {
            store.notify('all');
            return;
          }
          store.inspector = null;
          showToast(t('toast.proxySaved'));
        } catch (err) {
          const message = extractErrorMessage(err);
          store.savingRouting = false;
          if (!isSameOrigin(origin)) {
            store.notify('all');
            return;
          }
          if (store.inspector) {
            store.inspector.saving = false;
            store.inspector.error = message;
          }
          showToast(t('toast.saveFailed', { error: message }));
        }
        store.notify('all');
      });
    },

    deleteProxy(id) {
      const origin = captureOrigin();
      return serializeRouting(async () => {
        if (abortIfStaleOrigin(origin)) return;
        const prevProxies = [...store.proxies];
        const prevDefaultId = store.defaultProxyId;
        const nextProxies = prevProxies.filter((p) => p.id !== id);
        const nextDefaultId = prevDefaultId === id ? (nextProxies[0]?.id || null) : prevDefaultId;
        try {
          const committed = await saveProxies(nextProxies, nextDefaultId, origin);
          if (!committed || !isSameOrigin(origin)) return;
          if (store.inspector?.id === id) store.inspector = null;
          showUndoToast(t('toast.proxyDeleted'), async () => {
            await saveProxies(prevProxies, prevDefaultId);
          });
        } catch (err) {
          if (!isSameOrigin(origin)) return;
          showToast(t('toast.saveFailed', { error: extractErrorMessage(err) }));
        }
        store.notify('all');
      });
    },

    setDefaultProxy(id) {
      const origin = captureOrigin();
      return serializeRouting(async () => {
        if (abortIfStaleOrigin(origin)) return;
        try {
          const committed = await saveProxies(store.proxies, id, origin);
          if (!committed || !isSameOrigin(origin)) return;
          const p = store.proxies.find((x) => x.id === id);
          if (p) showToast(t('toast.defaultChanged', { name: proxyDisplayName(p) }));
        } catch (err) {
          if (!isSameOrigin(origin)) return;
          showToast(t('toast.saveFailed', { error: extractErrorMessage(err) }));
        }
        store.notify('all');
      });
    },

    async testProxy(proxy, openDrawer = false, targetHost = 'www.google.com', targetPort = 80) {
      const startProfile = store.activeProfile;
      const startRev = store.routingRevision ?? 0;
      const startFp = effectiveProxyFingerprint(proxy, store.proxies);
      const token = nextProxyTestToken++;
      proxyTestTokens.set(proxy.id, token);
      const isCurrent = () => (
        proxyTestTokens.get(proxy.id) === token &&
        store.activeProfile === startProfile &&
        (store.routingRevision ?? 0) === startRev &&
        proxyMatchesFingerprint(proxy.id, startFp)
      );

      try {
        store.testingProxyIds.add(proxy.id);
        if (openDrawer) {
          store.inspector = { type: 'checker', id: proxy.id, targetHost, targetPort, result: null };
        }
        store.notify('all');

        const result = await bridge.testProxy(proxy, targetHost, targetPort, {
          checkExitIp: store.exitIpCheckEnabled,
          exitIpEndpoint: store.exitIpEndpoint,
        });
        if (!isCurrent()) return;
        if (isErrorPayload(result)) throw new Error(result.error || 'Proxy test failed');
        store.proxies = store.proxies.map((p) => p.id === proxy.id ? { ...p, health: result } : p);
        if (store.inspector?.type === 'checker' && store.inspector?.id === proxy.id) {
          store.inspector.result = result;
        }
      } catch (err) {
        if (isCurrent()) {
          showToast(t('toast.actionFailed', { error: extractErrorMessage(err) }));
        }
      } finally {
        if (proxyTestTokens.get(proxy.id) === token) {
          proxyTestTokens.delete(proxy.id);
          store.testingProxyIds.delete(proxy.id);
        }
        store.notify('all');
      }
    },

    async testAllProxies() {
      const targets = store.proxies.filter((p) => p.type !== 'chain');
      if (targets.length === 0) return;
      const startProfile = store.activeProfile;
      const startRev = store.routingRevision ?? 0;
      const batchToken = ++activeTestAllToken;
      const batchTokens = new Map();
      const targetFps = new Map();
      const isBatchFresh = () => store.activeProfile === startProfile && (store.routingRevision ?? 0) === startRev;

      try {
        store.testingAll = true;
        targets.forEach((p) => {
          const tok = nextProxyTestToken++;
          batchTokens.set(p.id, tok);
          targetFps.set(p.id, effectiveProxyFingerprint(p, store.proxies));
          proxyTestTokens.set(p.id, tok);
          store.testingProxyIds.add(p.id);
        });
        store.notify('all');

        let cursor = 0;
        const workerCount = Math.min(TEST_ALL_CONCURRENCY, targets.length);
        const runWorker = async () => {
          while (cursor < targets.length) {
            const p = targets[cursor++];
            const tok = batchTokens.get(p.id);
            const fp = targetFps.get(p.id);
            const isCurrent = () => (
              proxyTestTokens.get(p.id) === tok &&
              isBatchFresh() &&
              proxyMatchesFingerprint(p.id, fp)
            );
            if (!isCurrent()) {
              if (proxyTestTokens.get(p.id) === tok) {
                proxyTestTokens.delete(p.id);
                store.testingProxyIds.delete(p.id);
              }
              continue;
            }
            try {
              const res = await bridge.testProxy(p, 'www.google.com', 80, {
                checkExitIp: store.exitIpCheckEnabled,
                exitIpEndpoint: store.exitIpEndpoint,
              });
              if (isCurrent() && !isErrorPayload(res)) {
                store.proxies = store.proxies.map((x) => x.id === p.id ? { ...x, health: res } : x);
              }
            } catch (err) {
              if (isCurrent()) {
                showToast(t('toast.actionFailed', { error: extractErrorMessage(err) }));
              }
            } finally {
              if (proxyTestTokens.get(p.id) === tok) {
                proxyTestTokens.delete(p.id);
                store.testingProxyIds.delete(p.id);
              }
              store.notify('view');
            }
          }
        };

        await Promise.allSettled(Array.from({ length: workerCount }, () => runWorker()));
        if (isBatchFresh() && activeTestAllToken === batchToken) showToast(t('toast.testAllDone'));
      } finally {
        targets.forEach((p) => {
          const tok = batchTokens.get(p.id);
          if (proxyTestTokens.get(p.id) === tok) {
            proxyTestTokens.delete(p.id);
            store.testingProxyIds.delete(p.id);
          }
        });
        if (activeTestAllToken === batchToken) {
          store.testingAll = false;
        }
        store.notify('all');
      }
    },

    // Activity
    clearActivityLogs() {
      store.activityLogs = [];
      bridge.clearActivityLogs?.();
      store.notify('all');
    },

    copyActivityLogs(list) {
      const text = list.map((l) => `[${l.timestamp}] [${l.level}] ${l.message}`).join('\n');
      copyText(text);
      showToast(t('common.copied'));
    },

    async checkUpdates() {
      try {
        const res = await bridge.checkUpdates();
        if (!res || typeof res !== 'object') {
          showToast(t('settings.updateCheckFailed', { error: 'Invalid response' }));
          return;
        }
        const status = res.status
          || (res.error ? 'error' : (res.isUpdateAvailable ? 'available' : 'upToDate'));
        if (status === 'unsupported') {
          showToast(t('settings.updateUnsupported'));
        } else if (status === 'error' || res.error) {
          showToast(t('settings.updateCheckFailed', { error: res.error || 'Unknown error' }));
        } else if (status === 'available' || res.isUpdateAvailable) {
          showToast(t('settings.updateAvailable', { version: res.latestVersion || '' }));
        } else {
          showToast(t('settings.upToDate'));
        }
      } catch (err) {
        showToast(t('settings.updateCheckFailed', { error: extractErrorMessage(err) }));
      }
    },
  };

  return actions;
}
