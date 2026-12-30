// Only the native transport is simulated. Use the real bridge and simulator.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createBridge } from '../src/bridge/protocol.js';
import { evaluateRuleMatch } from '../src/utils.js';

const cases = JSON.parse(readFileSync(new URL('../../tests/shared_rule_cases.json', import.meta.url)));
for (const item of cases.matchCases) {
  const result = evaluateRuleMatch([{
    enabled: true, processNames: '*', includeLocalhost: true, protocol: item.proto, targetHosts: item.pattern,
    targetPorts: item.ports, action: 'BLOCK',
  }], [], null, { process: 'test', protocol: item.proto, host: item.domains[0] ?? item.ip, port: item.port });
  assert.equal(result.matched, item.expect, item.id);
}
for (const item of cases.priorityCases) {
  const rules = item.rules.map(r => ({ ...r, protocol: r.proto, processNames: '*', targetHosts: r.hosts, targetPorts: r.ports }));
  const hit = evaluateRuleMatch(rules, [], null, { process: 'test', host: item.sample.ip, port: item.sample.port, protocol: item.sample.proto });
  assert.equal(hit.index + 1, item.expectRule, item.id);
  assert.equal(hit.rule.action, item.expectAction, item.id);
}
globalThis.window = { __TAURI_INTERNALS__: { invoke: async (cmd, params) => {
  if (cmd === 'pb_save_rules' || cmd === 'pb_save_proxies') assert.equal(params.expectedRevision, 7);
  if (cmd === 'pb_save_rules') throw new Error('disk full');
  if (cmd === 'pb_save_proxies') return { ok: false };
  if (cmd === 'pb_switch_profile') return null;
  return { ok: true };
} } };
const tauri = createBridge();
await assert.rejects(tauri.saveRules([], 7), /disk full/);
await assert.rejects(tauri.saveProxies([], null, 7), /save_proxies failed/);
await assert.rejects(tauri.switchProfile('bad'), /switch_profile failed/);
assert.equal((await tauri.saveLogFilters([])).ok, true);
const queue = [];
globalThis.window = { webkit: { messageHandlers: { proxyvane: { postMessage(message) { queue.push(message); } } } } };
const mac = createBridge();
const save = mac.saveRules([], 8);
const update = mac.saveProxies([], null, 8);
assert.deepEqual(queue.map(msg => msg.params.expectedRevision), [8, 8]);
window.__PROXYVANE_ON_MESSAGE__({ type: 'response', id: queue[1].id, error: 'extension refused proxies' });
window.__PROXYVANE_ON_MESSAGE__({ type: 'response', id: queue[0].id, result: { ok: false, error: 'invalid rules' } });
await Promise.all([
  assert.rejects(save, /invalid rules/),
  assert.rejects(update, /extension refused proxies/),
]);

// R07: WKWebView bridge enforces bounded timeouts, marks unknown write outcomes, and cleans up on dispose
{
  const droppedQueue = [];
  const events = [];
  globalThis.window = { webkit: { messageHandlers: { proxyvane: { postMessage(m) { droppedQueue.push(m); } } } } };
  const timedBridge = createBridge({ timeoutMs: 40 });
  timedBridge.subscribe((ev, payload) => events.push({ ev, payload }));

  await assert.rejects(timedBridge.saveRules([], 1, 'Default'), /timed out.*outcome unknown/);
  assert.equal(timedBridge.isWriteOutcomeUnknown(), true);
  assert.ok(events.some((e) => e.ev === 'resync_required' && e.payload.unknownWriteOutcome === true));
  // Further writes are refused until state resync completes
  await assert.rejects(timedBridge.updateSetting('closeToTray', false), /Previous write timed out/);

  // Explicit resync with partial or error snapshot must NOT unlock unknown write state
  const badPartialP = timedBridge.refreshEngineStatus(false);
  const badPartialMsg = droppedQueue[droppedQueue.length - 1];
  window.__PROXYVANE_ON_MESSAGE__({ type: 'response', id: badPartialMsg.id, result: { engineEnabled: true } });
  await badPartialP;
  assert.equal(timedBridge.isWriteOutcomeUnknown(), true);

  const badErrP = timedBridge.refreshEngineStatus(false);
  const badErrMsg = droppedQueue[droppedQueue.length - 1];
  window.__PROXYVANE_ON_MESSAGE__({ type: 'response', id: badErrMsg.id, result: { ok: false, error: 'offline' } });
  await assert.rejects(badErrP, /offline/);
  assert.equal(timedBridge.isWriteOutcomeUnknown(), true);

  // Full authoritative resync snapshot started AFTER timeout clears unknown write state
  const resyncP = timedBridge.refreshEngineStatus(false);
  const resyncMsg = droppedQueue[droppedQueue.length - 1];
  window.__PROXYVANE_ON_MESSAGE__({
    type: 'response',
    id: resyncMsg.id,
    result: { activeProfile: 'Default', rules: [], proxies: [], routingRevision: 2 },
  });
  await resyncP;
  assert.equal(timedBridge.isWriteOutcomeUnknown(), false);

  // Pre-timeout in-flight getInitialState resolving AFTER a write timeout must NOT clear writeOutcomeUnknown
  const slowWriteP = timedBridge.saveRules([], 2, 'Default');
  await new Promise((r) => setTimeout(r, 15));
  const earlyInitP = timedBridge.getInitialState();
  const earlyInitMsg = droppedQueue[droppedQueue.length - 1];
  await assert.rejects(slowWriteP, /timed out.*outcome unknown/);
  assert.equal(timedBridge.isWriteOutcomeUnknown(), true);
  window.__PROXYVANE_ON_MESSAGE__({
    type: 'response',
    id: earlyInitMsg.id,
    result: { activeProfile: 'Default', rules: [], proxies: [], routingRevision: 2 },
  });
  await earlyInitP;
  assert.equal(timedBridge.isWriteOutcomeUnknown(), true);

  // Disposing rejects any in-flight request immediately
  const inflight = timedBridge.listRunningApps();
  timedBridge.dispose('window closed');
  await assert.rejects(inflight, /window closed/);
}

// R07 + R01: Tauri host shares the same timeout, unknown-write latch, strict resync, dispose, and reset_corrupted_settings
{
  const pendingResolvers = new Map();
  let tauriCalls = [];
  globalThis.window = {
    __TAURI_INTERNALS__: {
      invoke(cmd, params) {
        tauriCalls.push({ cmd, params });
        if (cmd === 'pb_reset_corrupted_settings') {
          return Promise.resolve({ activeProfile: 'Default', settingsReadOnly: false, rules: [], proxies: [], routingRevision: 1 });
        }
        return new Promise((resolve) => {
          pendingResolvers.set(cmd + '#' + tauriCalls.length, resolve);
        });
      },
    },
  };
  const tauriTimed = createBridge({ timeoutMs: 35 });
  const resetRes = await tauriTimed.resetCorruptedSettings();
  assert.equal(resetRes.settingsReadOnly, false);

  await assert.rejects(tauriTimed.saveRules([], 1, 'Default'), /timed out.*outcome unknown/);
  assert.equal(tauriTimed.isWriteOutcomeUnknown(), true);
  await assert.rejects(tauriTimed.updateSetting('closeToTray', false), /Previous write timed out/);

  // Partial reply does not unlock
  const pPartial = tauriTimed.refreshEngineStatus(false);
  pendingResolvers.get('pb_refresh_engine_status#' + tauriCalls.length)({ engineEnabled: true });
  await pPartial;
  assert.equal(tauriTimed.isWriteOutcomeUnknown(), true);

  // Full snapshot unlocks
  const pFull = tauriTimed.refreshEngineStatus(false);
  pendingResolvers.get('pb_refresh_engine_status#' + tauriCalls.length)({
    activeProfile: 'Default', rules: [], proxies: [], routingRevision: 3,
  });
  await pFull;
  assert.equal(tauriTimed.isWriteOutcomeUnknown(), false);

  // Dispose rejects pending Tauri request
  const hanging = tauriTimed.listRunningApps();
  tauriTimed.dispose('tauri window closed');
  await assert.rejects(hanging, /tauri window closed/);
}
