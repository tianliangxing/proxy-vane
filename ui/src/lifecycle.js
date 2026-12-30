// Pure visibility & event-coalescing controller shared between main.js (WebView)
// and automated host tests (jsc / Node).
// Suppresses hidden-window DOM/V8 churn while keeping tray/service state authoritative,
// then pulls one fresh snapshot on restore.
import { applyProfileState, appendBoundedQueue, MAX_QUEUED_CONNS } from './actions.js';

export function createVisibilityController({
  bridge,
  store,
  isHidden,
  scheduleFrame = null,
  onPausedBadge = () => {},
}) {
  let dirty = false;
  let resyncing = false;
  let inFlight = null;
  let pendingScope = null;
  let frameScheduled = false;

  function isConnectionsFrozen() {
    return store.activeNav === 'connections' && Boolean(store.connPaused || store.connHoverFrozen);
  }

  function mergeScope(cur, next) {
    if (!cur || cur === next) return next;
    return 'all';
  }

  function flushRender() {
    frameScheduled = false;
    const scope = pendingScope;
    pendingScope = null;
    if (!scope || isHidden()) {
      if (scope) dirty = true;
      return;
    }
    store.notify(scope);
  }

  function requestRender(scope) {
    if (isHidden()) {
      dirty = true;
      return;
    }
    if (typeof scheduleFrame === 'function') {
      pendingScope = mergeScope(pendingScope, scope);
      if (!frameScheduled) {
        frameScheduled = true;
        scheduleFrame(flushRender);
      }
      return;
    }
    store.notify(scope);
  }

  function ingestConnections(items) {
    if (!Array.isArray(items) || items.length === 0) return;
    if (isHidden()) {
      dirty = true;
      return;
    }
    if (isConnectionsFrozen()) {
      store.connQueued = appendBoundedQueue(store.connQueued || [], items, MAX_QUEUED_CONNS);
      if (store.connPaused) onPausedBadge(store.connQueued.length);
      return;
    }
    const max = store.autoClearLogs ? 500 : 4000;
    if (inFlight) inFlight.connections = Math.min(max, inFlight.connections + items.length);
    const next = store.connections.concat(items);
    store.connections = next.length > max ? next.slice(next.length - max) : next;
    requestRender('connections');
  }

  function mergePausedSnapshotConnections(snapConns) {
    const seen = new Set();
    for (const c of (store.connections || [])) {
      if (c && c.id != null) seen.add(c.id);
    }
    const merged = [];
    for (const c of snapConns) {
      if (c && c.id != null) {
        if (seen.has(c.id)) continue;
        seen.add(c.id);
      }
      merged.push(c);
    }
    for (const c of (store.connQueued || [])) {
      if (c && c.id != null) {
        if (seen.has(c.id)) continue;
        seen.add(c.id);
      }
      merged.push(c);
    }
    store.connQueued = merged.length > MAX_QUEUED_CONNS
      ? merged.slice(merged.length - MAX_QUEUED_CONNS)
      : merged;
    if (store.connPaused) onPausedBadge(store.connQueued.length);
  }

  // Keep counts only during the pull. The bounded store already owns the items,
  // including events that arrived after the native snapshot was taken.
  function mergeTail(snapshot, live, count, limit) {
    if (!count || !Array.isArray(snapshot)) return snapshot;
    const seen = new Set(snapshot.map(item => item.id));
    const added = live.slice(-count).filter(item => {
      if (item.id == null) return true;
      if (seen.has(item.id)) return false;
      seen.add(item.id);
      return true;
    });
    return snapshot.concat(added).slice(-limit);
  }

  function applySnapshot(snap, delta) {
    if (!snap || typeof snap !== 'object') return;
    if (snap.routingRevision < store.routingRevision) return;
    const profileChanged = Boolean(snap.activeProfile && snap.activeProfile !== store.activeProfile);
    if (profileChanged) {
      if (Array.isArray(store.connQueued)) {
        store.connQueued = [];
        if (store.connPaused) onPausedBadge(0);
      }
      applyProfileState(store, snap);
      return;
    }
    if (delta.profile === store.activeProfile) {
      // Never apply an older routing patch to a newer configuration.
      if (delta.patch && (delta.patch.routingRevision ?? delta.revision) >= (snap.routingRevision ?? delta.revision)) {
        snap = { ...snap, ...delta.patch };
      }
      if (delta.activity && Array.isArray(snap.activityLogs)) {
        snap = { ...snap, activityLogs: mergeTail(snap.activityLogs, store.activityLogs, delta.activity, 500) };
      }
      if (delta.connections && Array.isArray(snap.connections)) {
        snap = { ...snap, connections: mergeTail(snap.connections, store.connections,
          delta.connections, store.autoClearLogs ? 500 : 4000) };
      }
    }
    if (Array.isArray(snap.connections) && isConnectionsFrozen()) {
      const { connections: snapConns, ...rest } = snap;
      applyProfileState(store, rest);
      mergePausedSnapshotConnections(snapConns);
      return;
    }
    applyProfileState(store, snap);
    if (Array.isArray(snap.connections) && Array.isArray(store.connQueued) && store.connQueued.length > 0) {
      if (!store.connPaused && !store.connHoverFrozen) {
        store.connQueued = [];
      } else {
        const seen = new Set();
        for (const c of (store.connections || [])) {
          if (c && c.id != null) seen.add(c.id);
        }
        store.connQueued = store.connQueued.filter((c) => {
          if (!c || c.id == null) return true;
          if (seen.has(c.id)) return false;
          seen.add(c.id);
          return true;
        });
        if (store.connPaused) onPausedBadge(store.connQueued.length);
      }
    }
  }

  async function resync(force = false) {
    if (resyncing) {
      if (force) dirty = true;
      return false;
    }
    if (!force && !dirty) return false;
    resyncing = true;
    let synced = false;
    let liveFollowupDone = false;
    try {
      do {
        dirty = false;
        const delta = { profile: store.activeProfile, revision: store.routingRevision ?? 0,
          connections: 0, activity: 0, patch: null };
        inFlight = delta;
        const snap = await bridge.getInitialState();
        if (snap && typeof snap === 'object') {
          applySnapshot(snap, delta);
          if (!isHidden()) {
            pendingScope = null;
            store.notify('all');
          } else {
            dirty = true;
          }
        }
        synced = true;
        if (!dirty && (delta.connections || delta.activity || delta.patch) && !liveFollowupDone && !isHidden()) {
          liveFollowupDone = true;
          dirty = true;
        }
      } while (dirty && !isHidden());
      return synced;
    } catch {
      dirty = true;
      return false;
    } finally {
      inFlight = null;
      resyncing = false;
    }
  }

  function handleEvent(event, payload) {
    if (event === 'resync_required') {
      return resync(true);
    }
    if (isHidden()) {
      dirty = true;
      return;
    }
    if (event === 'connection') {
      if (payload != null) {
        ingestConnections([payload]);
      }
    } else if (event === 'connections_batch') {
      if (Array.isArray(payload) && payload.length > 0) {
        ingestConnections(payload);
      }
    } else if (event === 'activity') {
      if (payload != null) {
        if (inFlight) inFlight.activity = Math.min(500, inFlight.activity + 1);
        const next = store.activityLogs.concat([payload]);
        store.activityLogs = next.length > 500 ? next.slice(next.length - 500) : next;
        requestRender('activity');
      }
    } else if (event === 'state_patch' && payload && typeof payload === 'object') {
      if (inFlight && !(payload.routingRevision < store.routingRevision)) {
        inFlight.patch = { ...inFlight.patch, ...payload };
      }
      applyProfileState(store, payload);
      requestRender('all');
    }
  }

  function handleVisibilityChange() {
    if (!isHidden() && dirty) {
      return resync(false);
    }
    return Promise.resolve(false);
  }

  return {
    handleEvent,
    handleVisibilityChange,
    resync,
    isDirty: () => dirty,
  };
}
