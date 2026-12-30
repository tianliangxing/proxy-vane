// Operational UI regression tests against real ui/src/actions.js (runnable in JSC and Node).
// Tests: save failure rollback + draft preservation, sequential saves, concurrent save serialization,
// profile switching while editing, engine lifecycle transitions, and unsupported startup toggle.
import { createActions, applyEnginePatch, applyProfileState, appendBoundedQueue, MAX_QUEUED_CONNS, getProxyUdpState, TEST_ALL_CONCURRENCY } from '../src/actions.js';

let passed = 0;
let failed = 0;

function check(name, cond, detail = '') {
  if (!cond) {
    failed++;
    const msg = `FAIL ${name}${detail ? ` (${detail})` : ''}`;
    if (typeof print === 'function') print(msg); else console.error(msg);
  } else {
    passed++;
  }
}

function makeHarness() {
  const toasts = [];
  const undo = [];
  const notifies = [];
  const store = {
    engineStatus: 'running',
    engineConnected: true,
    engineEnabled: true,
    engineError: null,
    errorStage: null,
    errorCode: null,
    activeProfile: 'Default',
    profiles: ['Default', 'Work'],
    proxies: [{ id: 'p1', name: 'Local', type: 'socks5', host: '127.0.0.1', port: 1080 }],
    defaultProxyId: 'p1',
    rules: [{ id: 'r1', name: 'Old', processNames: '*', targetHosts: '*', targetPorts: '*', protocol: 'TCP', action: 'DIRECT', enabled: true }],
    selectedRuleIds: new Set(['r1']),
    inspector: null,
    runAtStartup: false,
    runAtStartupSupported: false,
    notify(scope) { notifies.push(scope); },
  };
  const callOrder = [];
  const bridge = {
    saveRulesImpl: async () => ({ ok: true }),
    saveProxiesImpl: async () => ({ ok: true }),
    switchProfileImpl: async (name) => ({ activeProfile: name, profiles: ['Default', 'Work'], rules: [], proxies: [], defaultProxyId: null, engineEnabled: true }),
    setEngineEnabledImpl: async (enabled) => ({ engineEnabled: enabled, engineConnected: true, engineStatus: enabled ? 'running' : 'stopped', engineError: null }),
    refreshEngineStatusImpl: async () => ({ engineEnabled: true, engineConnected: true, engineStatus: 'running', engineError: null }),
    updateSettingImpl: async () => ({ ok: true }),
    saveRules(rules) { callOrder.push(`saveRules:${rules.map((r) => r.id).join(',')}`); return this.saveRulesImpl(rules); },
    saveProxies(proxies, defId) { callOrder.push(`saveProxies:${defId}`); return this.saveProxiesImpl(proxies, defId); },
    switchProfile(name) { callOrder.push(`switchProfile:${name}`); return this.switchProfileImpl(name); },
    setEngineEnabled(enabled) { return this.setEngineEnabledImpl(enabled); },
    refreshEngineStatus(reconnect) { return this.refreshEngineStatusImpl(reconnect); },
    updateSetting(k, v) { return this.updateSettingImpl(k, v); },
  };
  const t = (key, params = {}) => params.error ? `${key}:${params.error}` : key;
  let downloaded = null;
  const actions = createActions({
    bridge,
    store,
    t,
    showToast(msg, options) { toasts.push(msg); if (options?.onAction) undo.push(options.onAction); },
    downloadJson(filename, data) { downloaded = { filename, data }; },
  });
  return { store, bridge, actions, toasts, undo, notifies, callOrder, getDownloaded: () => downloaded };
}

// 1. Save rule failure rolls back, preserves inspector & draft, emits error toast & inline error
{
  const h = makeHarness();
  const draft = { id: 'r2', name: 'DraftRule', processNames: 'curl', targetHosts: 'example.com', targetPorts: '443', protocol: 'TCP', action: 'BLOCK', enabled: true };
  h.store.inspector = { type: 'rule', id: null, draft };
  let releaseSave;
  h.bridge.saveRulesImpl = async () => {
    await new Promise((resolve) => { releaseSave = resolve; });
    throw new Error('disk full');
  };

  const pendingSave = h.actions.saveRule({ ...draft });
  await Promise.resolve();
  check('rule_saving_sets_busy_flags', h.store.savingRouting === true && h.store.inspector.saving === true && h.store.inspector.error === null);
  releaseSave();
  await pendingSave;
  check('rule_fail_clears_busy_flags', h.store.savingRouting === false && h.store.inspector.saving === false);
  check('rule_fail_sets_inspector_error', h.store.inspector.error === 'disk full');
  check('rule_fail_keeps_old_rules', h.store.rules.length === 1 && h.store.rules[0].id === 'r1');
  check('rule_fail_keeps_inspector_open', h.store.inspector !== null && h.store.inspector.draft === draft);
  check('rule_fail_preserves_draft_input', h.store.inspector.draft.name === 'DraftRule');
  check('rule_fail_shows_error_toast', h.toasts.some((m) => m.includes('disk full')));

  // 2. Subsequent save succeeds and closes inspector
  h.bridge.saveRulesImpl = async () => ({ ok: true });
  await h.actions.saveRule({ ...draft });
  check('rule_retry_commits', h.store.rules.length === 2 && h.store.rules[1].id === 'r2');
  check('rule_retry_closes_inspector', h.store.inspector === null && h.store.savingRouting === false);
}

// 3. Proxy save failure rolls back proxies & defaultProxyId and keeps draft open
{
  const h = makeHarness();
  const draft = { id: 'p2', name: 'NewProxy', type: 'socks5', host: '10.0.0.1', port: 1080 };
  h.store.inspector = { type: 'proxy', id: null, draft };
  h.bridge.saveProxiesImpl = async () => ({ ok: false, error: 'extension refused' });

  await h.actions.saveProxy(draft);
  check('proxy_fail_clears_busy_and_sets_error', h.store.savingRouting === false && h.store.inspector.saving === false && h.store.inspector.error === 'extension refused');
  check('proxy_fail_keeps_old_proxies', h.store.proxies.length === 1 && h.store.defaultProxyId === 'p1');
  check('proxy_fail_keeps_inspector_open', h.store.inspector !== null && h.store.inspector.draft.name === 'NewProxy');
  check('proxy_fail_shows_error_toast', h.toasts.some((m) => m.includes('extension refused')));
}

// 4. Overlapping/concurrent saves serialize cleanly without dropping the second save
{
  const h = makeHarness();
  let releaseFirst;
  const firstPending = new Promise((resolve) => { releaseFirst = resolve; });
  let count = 0;
  h.bridge.saveRulesImpl = async (rules) => {
    count++;
    if (count === 1) {
      await firstPending;
      throw new Error('first failed');
    }
    return { ok: true, rules };
  };

  const p1 = h.actions.saveRule({ id: 'r_first', name: 'First', processNames: '*', targetHosts: '*', targetPorts: '*', protocol: 'TCP', action: 'DIRECT', enabled: true });
  const p2 = h.actions.saveRule({ id: 'r_second', name: 'Second', processNames: '*', targetHosts: '*', targetPorts: '*', protocol: 'TCP', action: 'BLOCK', enabled: true });
  releaseFirst();
  await Promise.all([p1, p2]);

  check('concurrent_saves_serialized_order', h.callOrder[0].includes('r_first') && h.callOrder[1].includes('r_second'));
  check('concurrent_second_save_wins_after_first_fail', h.store.rules.some((r) => r.id === 'r_second') && !h.store.rules.some((r) => r.id === 'r_first'));
}

// 5. Switching profile while editing: failed switch preserves current profile and draft
{
  const h = makeHarness();
  const draft = { id: 'r_edit', name: 'Editing' };
  h.store.inspector = { type: 'rule', id: null, draft };
  h.bridge.switchProfileImpl = async () => { throw new Error('corrupted profile'); };

  await h.actions.switchProfile('Work');
  check('switch_fail_keeps_active_profile', h.store.activeProfile === 'Default');
  check('switch_fail_keeps_draft', h.store.inspector?.draft?.name === 'Editing');
  check('switch_fail_keeps_selection', h.store.selectedRuleIds.has('r1'));
  check('switch_fail_toast', h.toasts.some((m) => m.includes('corrupted profile')));

  h.bridge.switchProfileImpl = async (name) => ({ activeProfile: name, profiles: ['Default', 'Work'], rules: [], proxies: [], defaultProxyId: null, engineEnabled: true });
  await h.actions.switchProfile('Work');
  check('switch_ok_updates_profile', h.store.activeProfile === 'Work');
  check('switch_ok_closes_inspector', h.store.inspector === null);
}

// 6. Engine disconnect, failed start, reconnect recovery, and unsupported startup toggle
{
  const h = makeHarness();
  h.bridge.setEngineEnabledImpl = async () => { throw new Error('service not running'); };
  await h.actions.toggleEngine();
  check('engine_toggle_fail_sets_failed_status', h.store.engineStatus === 'failed' && h.store.engineEnabled === true);
  check('engine_toggle_fail_records_error', h.store.engineError === 'service not running');

  h.bridge.refreshEngineStatusImpl = async () => { throw new Error('socket missing'); };
  await h.actions.refreshEngineStatus(true);
  check('refresh_fail_sets_disconnected', h.store.engineStatus === 'disconnected' && h.store.engineConnected === false && h.store.engineEnabled === false);

  h.bridge.refreshEngineStatusImpl = async () => ({ engineStatus: 'running', engineConnected: true, engineEnabled: true, engineError: null });
  await h.actions.refreshEngineStatus(true);
  check('refresh_ok_recovers_running', h.store.engineStatus === 'running' && h.store.engineConnected === true && h.store.engineEnabled === true && h.store.engineError === null);

  h.bridge.updateSettingImpl = async () => { throw new Error('unsupported on Windows'); };
  await h.actions.updateSetting('runAtStartup', true);
  check('startup_unsupported_rolls_back', h.store.runAtStartup === false && h.toasts.some((m) => m.includes('unsupported')));
}

// Startup diagnostics survive both live state_patch and complete controller snapshots.
{
  const h = makeHarness();
  applyEnginePatch(h.store, {
    engineStatus: 'failed', engineConnected: true, engineEnabled: false,
    engineError: 'WinDivert open failed', errorStage: 'windivert-open', errorCode: 1450,
  });
  check('engine_patch_preserves_error_stage_and_code', h.store.errorStage === 'windivert-open' && h.store.errorCode === 1450);

  applyProfileState(h.store, {
    activeProfile: 'Default', routingRevision: 1, engineStatus: 'failed', engineEnabled: false,
    errorStage: 'udp-relay', errorCode: 10048,
  });
  check('profile_snapshot_preserves_error_stage_and_code', h.store.errorStage === 'udp-relay' && h.store.errorCode === 10048);

  applyEnginePatch(h.store, {
    engineStatus: 'running', engineConnected: true, engineEnabled: true,
    engineError: null, errorStage: null, errorCode: null,
  });
  check('engine_recovery_clears_stale_diagnostics', h.store.engineStatus === 'running' && h.store.errorStage === null && h.store.errorCode === null);

  const legacy = makeHarness();
  applyProfileState(legacy.store, { activeProfile: 'Default', routingRevision: 1, rules: [] });
  applyEnginePatch(legacy.store, { engineStatus: 'stopped', engineEnabled: false });
  check('legacy_snapshot_without_diagnostics_remains_compatible', legacy.store.errorStage === null && legacy.store.errorCode === null && legacy.store.engineStatus === 'stopped');
}

// Undo is scoped to the last confirmed mutation, even if a switch was queued first.
for (const operation of ['deleteRule', 'batchDeleteRules', 'deleteProxy']) {
  const h = makeHarness();
  await h.actions[operation](operation === 'deleteProxy' ? 'p1' : 'r1');
  const switching = h.actions.switchProfile('Work');
  await Promise.all([switching, h.undo[0]()]);
  check(operation + '_no_stale_write', h.callOrder.length === 2 && !h.store.rules.length && !h.store.proxies.length);
  check(operation + '_capability_preserved', h.store.runAtStartupSupported === false);
}
{
  const h = makeHarness();
  await h.actions.deleteRule('r1');
  await h.actions.saveRule({id:'r2', action:'DIRECT'});
  await h.undo[0]();
  check('edit_invalidates_undo', h.callOrder.length === 2 && h.store.rules[0].id === 'r2');
  await h.actions.deleteRule('r2');
  await h.undo[1]();
  await h.undo[1]();
  check('latest_undo_once', h.callOrder.length === 4 && h.store.rules[0].id === 'r2');
}
{
  const h = makeHarness();
  await h.actions.deleteRule('r1');
  await h.actions.switchProfile('Work');
  await h.actions.switchProfile('Default');
  await h.undo[0]();
  check('return_to_same_profile_invalidates_undo', h.callOrder.length === 3);
}

{
  const h = makeHarness();
  await h.actions.deleteRule('r1');
  h.store.inspector = { draft: { name: 'Old profile' } };
  applyProfileState(h.store, { activeProfile: 'Work', routingRevision: 2, rules: [{ id: 'w1' }] });
  await h.undo[0]();
  check('native_switch_invalidates_undo', h.callOrder.length === 1 && h.store.rules[0].id === 'w1');
  check('native_switch_clears_editor', !h.store.inspector && !h.store.selectedRuleIds.size);
  h.bridge.setEngineEnabledImpl = async () => ({ engineEnabled: false, routingRevision: 3 });
  await h.actions.toggleEngine();
  check('engine_reply_advances_revision', h.store.routingRevision === 3);
  h.bridge.refreshEngineStatusImpl = async () => ({ engineEnabled: true, routingRevision: 2, rules: [] });
  await h.actions.refreshEngineStatus();
  check('late_refresh_cannot_revert_state', !h.store.engineEnabled && h.store.rules[0].id === 'w1');
}

// P1-A: testProxy / testAllProxies cleanup, bounded concurrency, and stale-result drop
{
  const h = makeHarness();
  h.store.testingProxyIds = new Set();
  h.store.testingAll = false;
  h.store.routingRevision = 1;
  h.bridge.testProxy = async () => { throw new Error('proxy offline'); };
  await h.actions.testProxy(h.store.proxies[0], true);
  check('testProxy_exception_clears_busy', !h.store.testingProxyIds.has('p1'));
  check('testProxy_exception_shows_toast', h.toasts.some((m) => m.includes('proxy offline')));

  // Stale health result dropped after profile switch while test is in flight
  let finishSlow;
  h.bridge.testProxy = () => new Promise((resolve) => { finishSlow = resolve; });
  const slow = h.actions.testProxy(h.store.proxies[0], true);
  h.store.activeProfile = 'Work';
  h.store.routingRevision = 2;
  finishSlow({ status: 'ok', latencyMs: 12, udpSupported: true, udpStatus: 'associated' });
  await slow;
  check('testProxy_stale_result_dropped', !h.store.proxies[0].health && !h.store.testingProxyIds.has('p1'));

  // testAllProxies respects concurrency cap, isolates failures, and always clears testingAll
  h.store.proxies = Array.from({ length: 6 }, (_, i) => ({ id: `px${i}`, name: `P${i}`, type: 'socks5', host: '127.0.0.1', port: 1080 + i }));
  let inflight = 0;
  let maxInflight = 0;
  h.bridge.testProxy = async (p) => {
    inflight++;
    if (inflight > maxInflight) maxInflight = inflight;
    await new Promise((r) => Promise.resolve().then(r));
    inflight--;
    if (p.id === 'px2') throw new Error('boom');
    return { status: 'ok', latencyMs: 20, udpSupported: true, udpStatus: 'associated' };
  };
  await h.actions.testAllProxies();
  check('testAll_concurrency_capped', maxInflight > 0 && maxInflight <= TEST_ALL_CONCURRENCY, `max=${maxInflight}`);
  check('testAll_clears_flags', h.store.testingAll === false && h.store.testingProxyIds.size === 0);
  check('testAll_partial_success', h.store.proxies[0].health?.status === 'ok' && !h.store.proxies[2].health && h.store.proxies[5].health?.status === 'ok');
}

// P1: overlapping testProxy token isolation + same-ID edit invalidation + testAll vs testProxy
{
  const h = makeHarness();
  h.store.testingProxyIds = new Set();
  h.store.testingAll = false;
  h.store.routingRevision = 1;
  h.store.proxies = [{ id: 'p1', name: 'P1', type: 'socks5', host: '127.0.0.1', port: 1080, sendDomain: true }];

  // (a) Two overlapping testProxy calls on same ID: #1 finishes after #2 -> #2 wins & busy stays true while #2 runs
  const resolvers = [];
  h.bridge.testProxy = () => new Promise((r) => resolvers.push(r));
  const t1 = h.actions.testProxy(h.store.proxies[0], true);
  const t2 = h.actions.testProxy(h.store.proxies[0], true);
  resolvers[0]({ status: 'error', latencyMs: 999 });
  await t1;
  check('overlap_single_keeps_busy_for_newer', h.store.testingProxyIds.has('p1'));
  check('overlap_single_drops_older_result', !h.store.proxies[0].health);
  resolvers[1]({ status: 'ok', latencyMs: 11, udpSupported: true, udpStatus: 'associated' });
  await t2;
  check('overlap_single_newer_wins_and_clears', !h.store.testingProxyIds.has('p1') && h.store.proxies[0].health?.latencyMs === 11);

  // (b) Same-ID proxy edit while testProxy is in flight drops stale result
  let finishEdited;
  h.bridge.testProxy = () => new Promise((r) => { finishEdited = r; });
  const tEdit = h.actions.testProxy(h.store.proxies[0], true);
  h.store.proxies = [{ ...h.store.proxies[0], port: 1081, health: null }];
  finishEdited({ status: 'ok', latencyMs: 22 });
  await tEdit;
  check('same_id_edit_drops_stale_result', !h.store.proxies[0].health && !h.store.testingProxyIds.has('p1'));

  // (c) Overlapping testAllProxies + newer single testProxy does not clear busy or overwrite newer result
  const allResolvers = [];
  h.bridge.testProxy = () => new Promise((r) => allResolvers.push(r));
  const batchP = h.actions.testAllProxies();
  const singleP = h.actions.testProxy(h.store.proxies[0], true);
  allResolvers[0]({ status: 'error', latencyMs: 555 });
  await batchP;
  check('overlap_batch_does_not_clear_newer_single_busy', h.store.testingProxyIds.has('p1') && h.store.testingAll === false);
  check('overlap_batch_drops_superseded_result', !h.store.proxies[0].health);
  allResolvers[1]({ status: 'ok', latencyMs: 7 });
  await singleP;
  check('overlap_batch_newer_single_wins', !h.store.testingProxyIds.has('p1') && h.store.testingProxyIds.size === 0 && h.store.proxies[0].health?.latencyMs === 7);

  // (d) saveProxy on same ID with changed fingerprint clears stale health and strips health on wire
  let sentProxies = null;
  const origSaveProxies = h.bridge.saveProxies;
  h.bridge.saveProxies = async (proxies, defaultId, expectedRev) => {
    sentProxies = proxies;
    return origSaveProxies.call(h.bridge, proxies, defaultId, expectedRev);
  };
  await h.actions.saveProxy({ ...h.store.proxies[0], port: 1082 });
  check('saveProxy_same_id_edit_clears_health', h.store.proxies[0].health === null);
  check('saveProxy_strips_health_on_wire', Array.isArray(sentProxies) && !('health' in sentProxies[0]));
}

// P1-B: bounded connQueued
{
  const initial = Array.from({ length: MAX_QUEUED_CONNS - 1 }, (_, i) => ({ id: i }));
  const next = appendBoundedQueue(initial, [{ id: 10000 }, { id: 10001 }, { id: 10002 }], MAX_QUEUED_CONNS);
  check('connQueued_bounded_cap', next.length === MAX_QUEUED_CONNS && next[next.length - 1].id === 10002);
}

// P1-C: accurate UDP badge states (never misreport untested SOCKS5 as UDP OK)
{
  check('udp_state_http_unsupported', getProxyUdpState({ type: 'http' }) === 'unsupported');
  check('udp_state_chain_unsupported', getProxyUdpState({ type: 'chain' }) === 'unsupported');
  check('udp_state_socks5_untested', getProxyUdpState({ type: 'socks5' }) === 'untested');
  check('udp_state_socks5_associated', getProxyUdpState({ type: 'socks5', health: { udpSupported: true, udpStatus: 'associated' } }) === 'associated');
  check('udp_state_socks5_verified', getProxyUdpState({ type: 'socks5', health: { udpSupported: true, udpStatus: 'verified' } }) === 'verified');
  check('udp_state_socks5_failed', getProxyUdpState({ type: 'socks5', health: { udpSupported: false, udpStatus: 'failed' } }) === 'failed');
  check('udp_state_legacy_fallback', getProxyUdpState({ type: 'socks5', health: { udpSupported: true } }) === 'associated');
}

// R03: exportActiveProfile emits Unified Schema v1, strips transient health, redacts credentials by default, and warns when plaintext opted-in
{
  const h = makeHarness();
  h.store.proxies = [
    { id: 'p1', name: 'AuthProxy', type: 'socks5', host: '127.0.0.1', port: 1080, username: 'alice', password: 'secret', health: { status: 'ok', exitIp: '1.2.3.4' } },
  ];
  // Safe-by-default: credentials redacted unless explicitly requested
  h.actions.exportActiveProfile();
  const dlDefault = h.getDownloaded();
  check('r03_export_schema_v1', dlDefault && dlDefault.data.schemaVersion === 1 && Array.isArray(dlDefault.data.proxies) && Array.isArray(dlDefault.data.rules));
  check('r03_export_strips_health', dlDefault && !('health' in dlDefault.data.proxies[0]));
  check('r03_export_redacts_by_default', dlDefault.data.proxies[0].username === '' && dlDefault.data.proxies[0].password === '');
  check('r03_export_plain_toast_by_default', h.toasts[h.toasts.length - 1] === 'toast.exported');

  // Explicit opt-in includes credentials and warns
  h.actions.exportActiveProfile({ includeCredentials: true });
  const dlCreds = h.getDownloaded();
  check('r03_export_includes_creds_on_opt_in', dlCreds.data.proxies[0].username === 'alice' && dlCreds.data.proxies[0].password === 'secret');
  check('r03_export_warns_credentials', h.toasts[h.toasts.length - 1] === 'toast.exportedWithCredentials');

  // Profile import action wires through bridge.importProfileData and updates active profile
  h.bridge.importProfileData = async (jsonStr) => ({
    activeProfile: 'Imported',
    profiles: ['Default', 'Work', 'Imported'],
    proxies: [],
    rules: [{ id: 'imp1', action: 'DIRECT' }],
    routingRevision: 5,
    rawLen: jsonStr.length,
  });
  await h.actions.importProfileJson('{"schemaVersion":1,"name":"Imported","proxies":[],"rules":[]}');
  check('r03_import_profile_action_updates_store', h.store.activeProfile === 'Imported' && h.store.rules.length === 1);
}

// R02: delayed profile switch prevents rule/proxy edit initiated on A from committing into B (including A->B->A)
{
  const h = makeHarness();
  h.store.activeProfile = 'A';
  h.store.routingRevision = 1;
  h.store.rules = [{ id: 'A-old', action: 'DIRECT' }];
  let releaseSwitch;
  const switchGate = new Promise((resolve) => { releaseSwitch = resolve; });
  h.bridge.switchProfileImpl = async (name) => {
    await switchGate;
    return { activeProfile: name, routingRevision: 2, profiles: ['A', 'B'], rules: [{ id: 'B-rule', action: 'BLOCK' }], proxies: [], defaultProxyId: null };
  };
  let outgoingRuleCalls = 0;
  h.bridge.saveRulesImpl = async () => { outgoingRuleCalls++; return { ok: true }; };

  const sw = h.actions.switchProfile('B');
  // While switch to B is in flight, UI still shows A -> submit edit from A
  const saveA = h.actions.saveRule({ id: 'A-rule', name: 'FromA', action: 'DIRECT' });
  releaseSwitch();
  await Promise.all([sw, saveA]);
  check('r02_delayed_switch_blocks_cross_profile_save', outgoingRuleCalls === 0 && h.store.activeProfile === 'B');
  check('r02_b_rules_uncontaminated', h.store.rules.length === 1 && h.store.rules[0].id === 'B-rule');

  // A -> B -> A invalidates an editor opened during the first visit to A
  const h2 = makeHarness();
  h2.store.activeProfile = 'A';
  h2.actions.openRuleEditor(null);
  const oldOrigin = h2.store.inspector.origin;
  h2.bridge.switchProfileImpl = async (name) => ({ activeProfile: name, rules: [], proxies: [] });
  await h2.actions.switchProfile('B');
  await h2.actions.switchProfile('A');
  // Simulate a stale inspector still referencing epoch 0
  h2.store.inspector = { type: 'rule', id: null, origin: oldOrigin };
  let abaCalls = 0;
  h2.bridge.saveRulesImpl = async () => { abaCalls++; return { ok: true }; };
  await h2.actions.saveRule({ id: 'stale-A', action: 'BLOCK' });
  check('r02_a_b_a_blocks_stale_draft', abaCalls === 0 && h2.store.rules.length === 0);
}

// R08: editing a hop invalidates dependent chain health while preserving unrelated chains
{
  const h = makeHarness();
  h.store.proxies = [
    { id: 'p', name: 'P', type: 'socks5', host: '1.1.1.1', port: 1080, health: { status: 'ok', exitIp: '1.1.1.1' } },
    { id: 'q', name: 'Q', type: 'socks5', host: '2.2.2.2', port: 1080, health: { status: 'ok', exitIp: '2.2.2.2' } },
    { id: 'r', name: 'R', type: 'socks5', host: '3.3.3.3', port: 1080, health: { status: 'ok', exitIp: '3.3.3.3' } },
    { id: 'c1', name: 'P->Q', type: 'chain', chain: ['p', 'q'], health: { status: 'ok', exitIp: '192.0.2.75' } },
    { id: 'c2', name: 'P->R', type: 'chain', chain: ['p', 'r'], health: { status: 'ok', exitIp: '192.0.2.99' } },
  ];
  await h.actions.saveProxy({ id: 'q', name: 'Q', type: 'socks5', host: 'edited.example', port: 1080 });
  const c1 = h.store.proxies.find((x) => x.id === 'c1');
  const c2 = h.store.proxies.find((x) => x.id === 'c2');
  const q = h.store.proxies.find((x) => x.id === 'q');
  check('r08_hop_and_dependent_chain_cleared', q.health === null && c1.health === null);
  check('r08_unrelated_chain_preserved', c2.health?.exitIp === '192.0.2.99');
}

// R09: 4-state checkUpdates & await-before-clear clearConnections (no unhandled rejection, keeps new entries)
{
  const h = makeHarness();
  h.bridge.checkUpdates = async () => ({ status: 'unsupported', isUpdateAvailable: false, error: 'not configured' });
  await h.actions.checkUpdates();
  check('r09_update_unsupported_toast', h.toasts[h.toasts.length - 1] === 'settings.updateUnsupported');

  h.bridge.checkUpdates = async () => ({ status: 'error', isUpdateAvailable: false, error: 'offline' });
  await h.actions.checkUpdates();
  check('r09_update_error_not_up_to_date', h.toasts[h.toasts.length - 1].includes('offline') && !h.toasts[h.toasts.length - 1].includes('upToDate'));

  h.bridge.checkUpdates = async () => ({ status: 'available', isUpdateAvailable: true, latestVersion: 'v5.0.0' });
  await h.actions.checkUpdates();
  check('r09_update_available_toast', h.toasts[h.toasts.length - 1] === 'settings.updateAvailable');

  h.bridge.checkUpdates = async () => ({ status: 'upToDate', isUpdateAvailable: false, error: null });
  await h.actions.checkUpdates();
  check('r09_update_up_to_date_toast', h.toasts[h.toasts.length - 1] === 'settings.upToDate');

  // clearConnections failure keeps existing connections and throws no unhandled rejection
  h.store.connections = [{ id: 1 }, { id: 2 }];
  h.store.connQueued = [{ id: 3 }];
  h.bridge.clearConnections = async () => { throw new Error('daemon offline'); };
  await h.actions.clearConnections();
  check('r09_clear_fail_keeps_connections', h.store.connections.length === 2 && h.store.connQueued.length === 1);

  // clearConnections success removes old entries while preserving entries arriving mid-flight (including full bounded queue!)
  let finishClear;
  h.bridge.clearConnections = () => new Promise((resolve) => { finishClear = resolve; });
  h.store.connections = [{ id: 1 }, { id: 2 }];
  h.store.connQueued = Array.from({ length: MAX_QUEUED_CONNS }, (_, i) => ({ id: 1000 + i }));
  const clrP = h.actions.clearConnections();
  h.store.connections.push({ id: 99 });
  h.store.connQueued = appendBoundedQueue(h.store.connQueued, [{ id: 99999 }], MAX_QUEUED_CONNS);
  finishClear({ ok: true });
  await clrP;
  check('r09_clear_ok_preserves_concurrent_new_entry', h.store.connections.length === 1 && h.store.connections[0].id === 99);
  check('r09_clear_full_bounded_queue_preserves_new_entry', h.store.connQueued.length === 1 && h.store.connQueued[0].id === 99999);
}

// R02 post-await origin re-check: late resolve/reject from profile A must NEVER mutate profile B's store
{
  // (a) updateSetting late resolve
  const h1 = makeHarness();
  h1.store.activeProfile = 'A';
  h1.store.dnsEnabled = true;
  let resolveA;
  h1.bridge.updateSettingImpl = () => new Promise((r) => { resolveA = r; });
  const pA = h1.actions.updateSetting('dnsEnabled', false);
  await Promise.resolve();
  applyProfileState(h1.store, { activeProfile: 'B', routingRevision: 5, dnsEnabled: true, rules: [], proxies: [] });
  resolveA({ ok: true });
  await pA;
  check('r02_post_await_setting_resolve_does_not_overwrite_b', h1.store.activeProfile === 'B' && h1.store.dnsEnabled === true);

  // (b) updateSetting late reject (must not rollback B with A's old value!)
  const h2 = makeHarness();
  h2.store.activeProfile = 'A';
  h2.store.dnsEnabled = false;
  let rejectA;
  h2.bridge.updateSettingImpl = () => new Promise((_, rej) => { rejectA = rej; });
  const pA2 = h2.actions.updateSetting('dnsEnabled', true);
  await Promise.resolve();
  applyProfileState(h2.store, { activeProfile: 'B', routingRevision: 6, dnsEnabled: true, rules: [], proxies: [] });
  rejectA(new Error('profile A mismatch'));
  await pA2;
  check('r02_post_await_setting_reject_does_not_rollback_b', h2.store.activeProfile === 'B' && h2.store.dnsEnabled === true);

  // (c) saveRule late resolve after external profile switch must not clobber B's rules
  const h3 = makeHarness();
  h3.store.activeProfile = 'A';
  h3.store.routingRevision = 1;
  let resolveRuleA;
  h3.bridge.saveRulesImpl = () => new Promise((r) => { resolveRuleA = r; });
  const pRuleA = h3.actions.saveRule({ id: 'rA', action: 'BLOCK' });
  await Promise.resolve();
  applyProfileState(h3.store, { activeProfile: 'B', routingRevision: 2, rules: [{ id: 'rB', action: 'DIRECT' }], proxies: [] });
  resolveRuleA({ ok: true, routingRevision: 3 });
  await pRuleA;
  check('r02_post_await_save_rule_does_not_clobber_b', h3.store.rules.length === 1 && h3.store.rules[0].id === 'rB' && h3.store.savingRouting === false);
}

// R01: UI resetCorruptedSettings clears settingsReadOnly and applies returned snapshot
{
  const h = makeHarness();
  h.store.settingsReadOnly = true;
  h.bridge.resetCorruptedSettings = async () => ({
    activeProfile: 'Default',
    settingsReadOnly: false,
    profileReadOnly: false,
    rules: [],
    proxies: [],
    routingRevision: 2,
  });
  await h.actions.resetCorruptedSettings();
  check('r01_reset_corrupted_settings_clears_flag', h.store.settingsReadOnly === false && h.toasts.includes('toast.settingsReset'));
}

// R10: macOS requiresApproval keeps runAtStartup false, sets pending approval flag, and alerts user
{
  const h = makeHarness();
  h.store.runAtStartup = false;
  h.store.runAtStartupPendingApproval = false;
  h.bridge.updateSettingImpl = async () => ({
    ok: true,
    status: 'requiresApproval',
    requiresApproval: true,
    runAtStartup: false,
  });
  await h.actions.updateSetting('runAtStartup', true);
  check('r10_requires_approval_keeps_switch_off', h.store.runAtStartup === false && h.store.runAtStartupPendingApproval === true);
  check('r10_requires_approval_shows_toast', h.toasts.includes('settings.startupNeedsApproval'));
}

const summary = failed === 0
  ? `ui actions regression tests: ALL PASS (${passed} checks)`
  : `ui actions regression tests: ${failed} FAILED`;
if (typeof print === 'function') print(summary); else console.log(summary);
if (failed > 0) throw new Error(`${failed} test(s) failed`);
