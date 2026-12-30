import { createBridge } from './bridge/protocol.js';
import { store } from './state.js';
import { t, resolveLocale } from './i18n/index.js';
import { downloadJson } from './utils.js';
import { createActions } from './actions.js';
import { createVisibilityController } from './lifecycle.js';
import { mountSidebar, updateSidebar } from './components/sidebar.js';
import { renderInspector } from './components/inspector.js';
import {
  openProfilePopover,
  openAppPickerModal,
  openTemplatesModal,
  openSimulatorModal,
} from './components/modal.js';
import { showToast, closeContextMenu } from './components/toast.js';
import { mountDashboard, updateDashboard } from './views/dashboard/index.js';
import { mountConnections, updateConnections } from './views/connections.js';
import { mountRules, updateRules } from './views/rules.js';
import { mountProxies, updateProxies } from './views/proxies.js';
import { mountActivity, updateActivity } from './views/activity.js';
import { mountSettings, updateSettings } from './views/settings.js';

const bridge = createBridge();

const VIEWS = {
  overview: { mount: mountDashboard, update: updateDashboard },
  connections: { mount: mountConnections, update: updateConnections },
  rules: { mount: mountRules, update: updateRules },
  proxies: { mount: mountProxies, update: updateProxies },
  activity: { mount: mountActivity, update: updateActivity },
  settings: { mount: mountSettings, update: updateSettings },
};

let windowThemeSeq = 0;

function syncWindowTheme(theme = store.theme) {
  if (!bridge.setWindowTheme) return;
  const seq = ++windowThemeSeq;
  Promise.resolve(bridge.setWindowTheme(theme)).then((res) => {
    if (seq !== windowThemeSeq) return;
    if (store.theme === 'system'
      && (res?.resolved === 'dark' || res?.resolved === 'light')
      && document.documentElement.dataset.theme !== res.resolved) {
      document.documentElement.dataset.theme = res.resolved;
      render('all');
    }
  }).catch(() => {});
}

function syncAppLocale() {
  if (!bridge.setAppLocale) return;
  Promise.resolve(bridge.setAppLocale(resolveLocale(store.language))).catch(() => {});
}

const actions = createActions({
  bridge,
  store,
  t,
  showToast,
  updateSidebar,
  syncWindowTheme,
  syncAppLocale,
  downloadJson,
  copyText: (text) => navigator.clipboard?.writeText(text).catch(() => {}),
  openProfilePopover,
  openAppPickerModal,
  openTemplatesModal,
  openSimulatorModal,
});

// Reactive Mount / Update Lifecycle Controller
let sidebarMounted = false;
let mountedNav = null;
let mountedLocale = null;

function render(scope = 'all') {
  const viewRoot = document.getElementById('view-root');
  if (!viewRoot) return;

  const currentLocale = resolveLocale(store.language);
  const localeChanged = mountedLocale !== currentLocale;

  if (!sidebarMounted || localeChanged) {
    document.title = t('appName');
    mountSidebar(actions);
    sidebarMounted = true;
  } else {
    updateSidebar();
  }

  if (scope === 'inspector') {
    renderInspector(actions);
    return;
  }

  const nav = store.activeNav;
  const view = VIEWS[nav];
  if (!view) return;

  const needsMount = mountedNav !== nav || localeChanged;
  if (needsMount) {
    view.mount(viewRoot, actions);
    mountedNav = nav;
    mountedLocale = currentLocale;
  } else if (scope === 'connections') {
    if (nav === 'overview' || nav === 'connections') view.update(viewRoot, actions);
  } else if (scope === 'activity') {
    if (nav === 'activity' || nav === 'settings' || nav === 'overview') view.update(viewRoot, actions);
  } else {
    view.update(viewRoot, actions);
  }

  if (scope === 'all') {
    renderInspector(actions);
  }
}

store.subscribe(render);

window.addEventListener('resize', closeContextMenu);

window.matchMedia('(prefers-color-scheme: dark)').addEventListener('change', () => {
  if (store.theme === 'system') {
    store.applyAppearance();
    syncWindowTheme('system');
    render('all');
  }
});

// Live bridge events with hidden-window suppression & restore resync
const lifecycle = createVisibilityController({
  bridge,
  store,
  isHidden: () => typeof document !== 'undefined' && document.hidden === true,
  scheduleFrame: typeof requestAnimationFrame === 'function' ? (fn) => requestAnimationFrame(fn) : null,
  onPausedBadge: (count) => {
    const badge = document.querySelector('#conn-pause-btn .seg-count');
    if (badge) badge.textContent = `+${count}`;
  },
});

if (typeof document !== 'undefined') {
  document.addEventListener('visibilitychange', () => {
    lifecycle.handleVisibilityChange();
  });
}

bridge.subscribe((event, payload) => {
  lifecycle.handleEvent(event, payload);
});

async function bootstrap() {
  store.applyAppearance();
  syncWindowTheme(store.theme);
  syncAppLocale();
  await lifecycle.resync(true);
  if (Array.isArray(store.storageNotices) && store.storageNotices.length > 0) {
    showToast(store.storageNotices[0].message);
  }
  render('all');
}

bootstrap();
