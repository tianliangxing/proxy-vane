// Executable JS tests for S5.3 hidden-window event suppression & restore resync
// (run via `jsc -m ui/tests/lifecycle_tests.mjs` or `node ui/tests/lifecycle_tests.mjs`).
import { createVisibilityController } from '../src/lifecycle.js';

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

// 1. Hidden window suppresses connection/activity/state renders and avoids array churn
{
  let hidden = true;
  const notifies = [];
  const frames = [];
  let initialCalls = 0;
  const inspector = { type: 'rule', id: 'r1', draft: { name: 'InProgress' } };
  const store = {
    activeProfile: 'Default',
    activeNav: 'connections',
    routingRevision: 2,
    autoClearLogs: false,
    connPaused: false,
    connHoverFrozen: false,
    connQueued: [],
    connections: [{ id: 1 }],
    activityLogs: [],
    engineEnabled: true,
    engineStatus: 'running',
    inspector,
    selectedRuleIds: new Set(['r1']),
    notify(scope) { notifies.push(scope); },
  };
  const bridge = {
    async getInitialState() {
      initialCalls++;
      return {
        activeProfile: 'Default',
        routingRevision: 3,
        engineEnabled: false,
        engineStatus: 'stopped',
        connections: [{ id: 1 }, { id: 2 }, { id: 3 }],
        activityLogs: [{ id: 10, message: 'tray paused' }],
      };
    },
  };
  const ctl = createVisibilityController({
    bridge,
    store,
    isHidden: () => hidden,
    scheduleFrame: (fn) => frames.push(fn),
  });

  const beforeRef = store.connections;
  ctl.handleEvent('connections_batch', [{ id: 2 }, { id: 3 }]);
  ctl.handleEvent('activity', { id: 10, message: 'tray paused' });
  ctl.handleEvent('state_patch', { engineEnabled: false, engineStatus: 'stopped' });

  check('hidden_suppresses_notifications', notifies.length === 0 && frames.length === 0);
  check('hidden_avoids_connections_array_copy', store.connections === beforeRef && store.connections.length === 1);
  check('hidden_marks_dirty', ctl.isDirty() === true);

  // Restore visibility -> pulls ONE fresh snapshot, updates connections/activity/engine, preserves open inspector
  hidden = false;
  await ctl.handleVisibilityChange();
  check('restore_pulls_once', initialCalls === 1 && ctl.isDirty() === false);
  check('restore_applies_latest_state', store.connections.length === 3 && store.activityLogs.length === 1 && store.engineEnabled === false);
  check('restore_preserves_same_profile_inspector', store.inspector === inspector);
  check('restore_notifies_all_once', notifies.length === 1 && notifies[0] === 'all');

  // Second visibilitychange when already clean does not re-fetch
  await ctl.handleVisibilityChange();
  check('clean_visibility_no_refetch', initialCalls === 1);
}

// 2. Explicit resync_required arriving while a resync is in flight triggers one clean follow-up pull (no dropped update)
{
  let initialCalls = 0;
  let releaseFirst;
  const firstPending = new Promise((r) => { releaseFirst = r; });
  const notifies = [];
  const store = {
    activeProfile: 'Default',
    routingRevision: 0,
    connections: [],
    activityLogs: [],
    notify(scope) { notifies.push(scope); },
  };
  const bridge = {
    async getInitialState() {
      initialCalls++;
      if (initialCalls === 1) {
        await firstPending;
        return { activeProfile: 'Default', routingRevision: 1, connections: [{ id: 99 }], activityLogs: [] };
      }
      return { activeProfile: 'Default', routingRevision: 2, connections: [{ id: 99 }, { id: 100 }], activityLogs: [] };
    },
  };
  const ctl = createVisibilityController({ bridge, store, isHidden: () => false });
  const p1 = ctl.handleEvent('resync_required', {});
  const p2 = ctl.handleEvent('resync_required', {});
  const p3 = ctl.handleEvent('resync_required', {});
  releaseFirst();
  await Promise.all([p1, p2, p3]);
  check('resync_required_coalesces_followup', initialCalls === 2 && store.connections.length === 2 && store.routingRevision === 2 && notifies.length === 2 && ctl.isDirty() === false);
}

// 3. Visible burst of 20 connection batches coalesces into a single animation frame render
{
  const notifies = [];
  const frames = [];
  const store = {
    activeNav: 'connections',
    autoClearLogs: true,
    connPaused: false,
    connHoverFrozen: false,
    connQueued: [],
    connections: [],
    activityLogs: [],
    notify(scope) { notifies.push(scope); },
  };
  const ctl = createVisibilityController({
    bridge: { async getInitialState() { return {}; } },
    store,
    isHidden: () => false,
    scheduleFrame: (fn) => frames.push(fn),
  });
  for (let i = 0; i < 20; i++) {
    ctl.handleEvent('connections_batch', [{ id: i }]);
  }
  check('visible_burst_schedules_single_frame', frames.length === 1 && notifies.length === 0 && store.connections.length === 20);
  frames[0]();
  check('frame_flush_renders_once', notifies.length === 1 && notifies[0] === 'connections');
}

// 4. Normal live events arriving during an in-flight resync trigger ONE bounded follow-up sync
// (no permanent overwrite by older snapshot, and continuous traffic during pass 2 never loops infinitely)
{
  let initialCalls = 0;
  let releaseFirst;
  let releaseSecond;
  const firstPending = new Promise((r) => { releaseFirst = r; });
  const secondPending = new Promise((r) => { releaseSecond = r; });
  const store = {
    activeProfile: 'Default',
    activeNav: 'connections',
    routingRevision: 1,
    autoClearLogs: false,
    connPaused: false,
    connHoverFrozen: false,
    connQueued: [],
    connections: [{ id: 1 }],
    activityLogs: [],
    notify() {},
  };
  let ctl;
  const bridge = {
    async getInitialState() {
      initialCalls++;
      if (initialCalls === 1) {
        await firstPending;
        // Older snapshot that predates live event id:2
        return { activeProfile: 'Default', routingRevision: 1, connections: [{ id: 1 }], activityLogs: [] };
      }
      if (initialCalls === 2) {
        // Simulate continuous live event arriving during follow-up pass as well
        ctl.handleEvent('connections_batch', [{ id: 3 }, { id: 4 }]);
        ctl.handleEvent('activity', { id: 20, message: 'during-followup' });
        ctl.handleEvent('state_patch', { engineEnabled: false });
        await secondPending;
        return {
          activeProfile: 'Default',
          routingRevision: 1,
          // Only the first item of the live batch made it into this snapshot.
          connections: [{ id: 1 }, { id: 2 }, { id: 3 }],
          activityLogs: [{ id: 10, message: 'during-pass-1' }],
          engineEnabled: true,
        };
      }
      throw new Error('unexpected 3rd resync call (infinite loop)');
    },
  };
  ctl = createVisibilityController({ bridge, store, isHidden: () => false });
  const resyncPromise = ctl.resync(true);
  // Live events arrive while pass 1 snapshot is still in flight
  ctl.handleEvent('connection', { id: 2 });
  ctl.handleEvent('activity', { id: 10, message: 'during-pass-1' });
  releaseFirst();
  releaseSecond();
  await resyncPromise;

  check(
    'live_event_during_resync_triggers_single_bounded_followup',
    initialCalls === 2 &&
      store.connections.map((c) => c.id).join(',') === '1,2,3,4' &&
      store.activityLogs.map((c) => c.id).join(',') === '10,20' &&
      store.engineEnabled === false &&
      ctl.isDirty() === false,
    `calls=${initialCalls} conns=${store.connections.map((c) => c.id).join(',')}`
  );
}

// 5. Paused/hover-frozen resync preserves frozen connections, merges unseen snapshot items into connQueued
// without duplicates, and unpausing produces an exact deduplicated timeline
{
  const badges = [];
  const store = {
    activeProfile: 'Default',
    activeNav: 'connections',
    routingRevision: 1,
    autoClearLogs: false,
    connPaused: true,
    connHoverFrozen: false,
    connQueued: [{ id: 2 }, { id: 3 }],
    connections: [{ id: 1 }],
    activityLogs: [],
    engineEnabled: true,
    notify() {},
  };
  const bridge = {
    async getInitialState() {
      return {
        activeProfile: 'Default',
        routingRevision: 2,
        engineEnabled: false,
        connections: [{ id: 1 }, { id: 2 }, { id: 3 }, { id: 4 }],
        activityLogs: [{ id: 11, message: 'synced' }],
      };
    },
  };
  const ctl = createVisibilityController({
    bridge,
    store,
    isHidden: () => false,
    onPausedBadge: (n) => badges.push(n),
  });

  await ctl.resync(true);
  check(
    'paused_resync_keeps_frozen_list_and_merges_queue_without_dupes',
    store.connections.map((c) => c.id).join(',') === '1' &&
      store.connQueued.map((c) => c.id).join(',') === '2,3,4' &&
      store.engineEnabled === false &&
      badges[badges.length - 1] === 3,
    `conns=${store.connections.map((c) => c.id)} queued=${store.connQueued.map((c) => c.id)}`
  );

  // Unpause flush matches actions.flushQueuedConnections: no duplicate ids
  const flushed = [...store.connections, ...store.connQueued];
  check('paused_unpause_has_no_duplicates', flushed.map((c) => c.id).join(',') === '1,2,3,4');

  // Resync while paused on another tab (nav !== 'connections') updates store.connections and drops overlapping connQueued
  store.activeNav = 'rules';
  store.connQueued = [{ id: 3 }, { id: 4 }, { id: 5 }];
  await ctl.resync(true);
  check(
    'off_tab_paused_resync_dedupes_connQueued',
    store.connections.map((c) => c.id).join(',') === '1,2,3,4' &&
      store.connQueued.map((c) => c.id).join(',') === '5',
    `queued=${store.connQueued.map((c) => c.id)}`
  );

  // Resync when unpaused clears stale connQueued cleanly
  store.connPaused = false;
  store.connQueued = [{ id: 99 }];
  await ctl.resync(true);
  check('unpaused_resync_clears_stale_queue', store.connQueued.length === 0);

  // Profile switch while paused clears old profile's connQueued and loads new profile connections
  store.activeNav = 'connections';
  store.connPaused = true;
  store.connQueued = [{ id: 50 }];
  bridge.getInitialState = async () => ({
    activeProfile: 'Work',
    routingRevision: 3,
    connections: [{ id: 100 }],
    activityLogs: [],
  });
  await ctl.resync(true);
  check(
    'profile_switch_resync_resets_paused_queue',
    store.activeProfile === 'Work' &&
      store.connections.map((c) => c.id).join(',') === '100' &&
      store.connQueued.length === 0
  );
}

// 6. Initial bootstrap must use lifecycle.resync so a live 1450 error cannot be overwritten
// by an older first snapshot. The follow-up snapshot contains the complete backend cache.
{
  const mainSource = typeof readFile === 'function'
    ? readFile('ui/src/main.js')
    : (await import('node:fs')).readFileSync('ui/src/main.js', 'utf8');
  const bootstrapStart = mainSource.indexOf('async function bootstrap() {');
  const bootstrapEnd = mainSource.indexOf('\nbootstrap();', bootstrapStart);
  const bootstrapSource = bootstrapStart >= 0 && bootstrapEnd > bootstrapStart
    ? mainSource.slice(bootstrapStart, bootstrapEnd)
    : '';
  check(
    'bootstrap_routes_initial_snapshot_through_lifecycle_resync',
    /await\s+lifecycle\.resync\(true\)/.test(bootstrapSource) &&
      !bootstrapSource.includes('bridge.getInitialState') &&
      !bootstrapSource.includes('applyProfileState')
  );

  let initialCalls = 0;
  let releaseFirst;
  const firstPending = new Promise((resolve) => { releaseFirst = resolve; });
  const errorMessage = 'Failed to open WinDivert (1450)';
  const cachedLog = { id: 1450, message: errorMessage };
  const startupLog = { id: 1, message: 'ProxyVane core starting' };
  const notifies = [];
  const store = {
    activeProfile: 'Default',
    activeNav: 'activity',
    routingRevision: 0,
    connections: [],
    activityLogs: [],
    notify(scope) { notifies.push(scope); },
  };
  const bridge = {
    async getInitialState() {
      initialCalls++;
      if (initialCalls === 1) {
        await firstPending;
        return { activeProfile: 'Default', routingRevision: 1, connections: [], activityLogs: [startupLog] };
      }
      return { activeProfile: 'Default', routingRevision: 1, connections: [], activityLogs: [startupLog, cachedLog] };
    },
  };
  const ctl = createVisibilityController({ bridge, store, isHidden: () => false });
  const bootstrap = ctl.resync(true);
  ctl.handleEvent('activity', cachedLog);
  releaseFirst();
  await bootstrap;

  const visibleErrors = store.activityLogs.filter((log) => log.message === errorMessage);
  check(
    'bootstrap_live_windivert_1450_survives_complete_cache_followup_exactly_once',
    initialCalls === 2 && store.activityLogs.length === 2 && visibleErrors.length === 1,
    `calls=${initialCalls} logs=${JSON.stringify(store.activityLogs)}`
  );
  check('bootstrap_final_all_render_exposes_1450', notifies[notifies.length - 1] === 'all');
}

const summary = failed === 0
  ? `ui lifecycle tests: ALL PASS (${passed} checks)`
  : `ui lifecycle tests: ${failed} FAILED`;
if (typeof print === 'function') print(summary); else console.log(summary);
if (failed > 0) throw new Error(`${failed} test(s) failed`);
