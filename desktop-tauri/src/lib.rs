mod config_sync;
mod controller;
mod engine;
#[cfg(target_os = "linux")]
mod ipc_linux;
#[cfg(windows)]
mod ipc_windows;
mod models;
mod profile_store;
mod proxy_tester;
mod single_instance;
mod tray;

use controller::AppController;
use engine::EngineClient;
use models::{
    ActivityLog, ConnectionLog, EngineStateInfo, LogFilter, PickedApp, ProxyConfig, ProxyRule,
    ProxyTestResult, RunningApp, UpdateInfo,
};
use profile_store::ProfileStore;
#[cfg(windows)]
use std::fs::OpenOptions;
#[cfg(windows)]
use std::io::Write;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Manager, State, WindowEvent};
use tray::{build_tray_menu, handle_tray_menu_event, refresh_tray_menu, TrayLocale, MAIN_TRAY_ID};

// Opt-in E2E evidence only. A file is used because the release Windows GUI has no console;
// without the explicit test path, ordinary launches do no I/O and emit nothing.
#[cfg(windows)]
pub(crate) fn e2e_startup(stage: &str, fields: &str) {
    let Ok(path) = std::env::var("PROXYVANE_E2E_STARTUP_LOG") else { return };
    if path.is_empty() { return; }
    if let Ok(mut file) = OpenOptions::new().create(true).append(true).open(path) {
        let _ = writeln!(file, "stage={stage} {fields}");
    }
}

#[cfg(not(windows))]
pub(crate) fn e2e_startup(_stage: &str, _fields: &str) {}

pub(crate) fn e2e_win32(error: &str) -> String {
    let code = error.split("Win32 error ").nth(1)
        .map(|tail| tail.chars().take_while(char::is_ascii_digit).collect::<String>())
        .filter(|digits| !digits.is_empty())
        .unwrap_or_else(|| "none".into());
    format!("win32={code}")
}

pub(crate) fn e2e_ipc_error(error: Option<&str>) -> String {
    let Some(error) = error else { return "error_class=none".into() };
    let lower = error.to_ascii_lowercase();
    let class = if lower.contains("hello") || lower.contains("handshake") || lower.contains("protocol mismatch")
        || lower.contains("transactional rules") {
        "hello"
    } else if lower.contains("refusing") || lower.contains("identity") || lower.contains("scm")
        || lower.contains("queryservicestatusex") {
        "identity"
    } else if lower.contains("pipe") || lower.contains("proxyvanesvc") {
        "pipe"
    } else {
        "other"
    };
    format!("error_class={class} {}", e2e_win32(error))
}

/// Suppresses WebView2 `eval()` wakeups while the main window is hidden in the tray
/// or minimized, while Rust's `AppController` keeps authoritative bounded state.
/// On show/restore, a single `resync_required` event triggers one fresh snapshot pull.
struct UiDeliveryGate {
    dirty: AtomicBool,
}

impl UiDeliveryGate {
    fn new() -> Self {
        Self {
            dirty: AtomicBool::new(false),
        }
    }

    fn should_deliver(visible: bool, minimized: bool) -> bool {
        visible && !minimized
    }

    fn note_suppressed(&self) {
        self.dirty.store(true, Ordering::Release);
    }

    fn take_dirty(&self) -> bool {
        self.dirty.swap(false, Ordering::AcqRel)
    }
}

fn eval_event(win: &tauri::WebviewWindow, event: &str, payload: &serde_json::Value) {
    let msg = serde_json::json!({
        "type": "event",
        "event": event,
        "payload": payload,
    });
    if let Ok(json) = serde_json::to_string(&msg) {
        let script = format!(
            "window.__PROXYVANE_ON_MESSAGE__ && window.__PROXYVANE_ON_MESSAGE__({json});"
        );
        let _ = win.eval(&script);
    }
}

pub(crate) fn push_event(app: &AppHandle, event: &str, payload: &serde_json::Value) {
    // Before setup() registers UiDeliveryGate, startup events are buffered in AppController
    // and delivered via get_initial_state. Never block background IPC reader threads waiting
    // on the main UI thread while setup() is synchronously starting the engine.
    if app.try_state::<Arc<UiDeliveryGate>>().is_none() {
        return;
    }
    let app_handle = app.clone();
    let event_name = event.to_string();
    let payload_val = payload.clone();
    let _ = app.run_on_main_thread(move || {
        let Some(win) = app_handle.get_webview_window("main") else {
            return;
        };
        let visible = win.is_visible().unwrap_or(false);
        let minimized = win.is_minimized().unwrap_or(false);
        if !UiDeliveryGate::should_deliver(visible, minimized) {
            if let Some(gate) = app_handle.try_state::<Arc<UiDeliveryGate>>() {
                gate.note_suppressed();
            }
            return;
        }
        eval_event(&win, &event_name, &payload_val);
    });
}

fn flush_dirty_ui(app: &AppHandle, win: &tauri::WebviewWindow) {
    if let Some(gate) = app.try_state::<Arc<UiDeliveryGate>>() {
        if gate.take_dirty() {
            eval_event(win, "resync_required", &serde_json::json!({}));
        }
    }
}

/// Tracks whether the user explicitly requested quitting so closing the main
/// window to the system tray (which destroys the WebView to free renderer
/// memory) does not terminate the background tray process.
pub(crate) struct AppExitGate {
    exiting: AtomicBool,
}

impl AppExitGate {
    pub(crate) fn new() -> Self {
        Self {
            exiting: AtomicBool::new(false),
        }
    }

    pub(crate) fn mark_exiting(&self) {
        self.exiting.store(true, Ordering::Release);
    }

    fn is_exiting(&self) -> bool {
        self.exiting.load(Ordering::Acquire)
    }

    fn should_prevent_exit(&self, code: Option<i32>) -> bool {
        code.is_none() && !self.is_exiting()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CloseOutcome {
    DestroyToTray,
    QuitApp,
}

fn close_outcome(close_to_tray: bool) -> CloseOutcome {
    if close_to_tray {
        CloseOutcome::DestroyToTray
    } else {
        CloseOutcome::QuitApp
    }
}

fn app_title_for_locale(locale: &str) -> &'static str {
    tray::tray_strings(locale).app_name
}

fn apply_window_title(win: &tauri::WebviewWindow, locale: &str) {
    let _ = win.set_title(app_title_for_locale(locale));
}

fn apply_window_icon(win: &tauri::WebviewWindow) {
    if let Ok(win_icon) = tauri::image::Image::from_bytes(include_bytes!("../icons/128x128.png")) {
        let _ = win.set_icon(win_icon);
    }
}

fn log_activity_error(app: &AppHandle, message: String) {
    if let Some(ctrl) = app.try_state::<Arc<AppController>>() {
        if let Ok(mut logs) = ctrl.activity_logs.lock() {
            logs.push(ActivityLog {
                id: chrono::Utc::now().timestamp_millis() as u64,
                timestamp: chrono::Local::now().format("%H:%M:%S").to_string(),
                level: "ERROR".into(),
                message,
            });
        }
    }
}

fn build_main_window(app: &AppHandle) -> Result<tauri::WebviewWindow, tauri::Error> {
    let locale = app
        .try_state::<Arc<TrayLocale>>()
        .map(|l| l.get())
        .unwrap_or_else(|| "zh-CN".to_string());
    let title = app_title_for_locale(&locale);
    if let Some(mut cfg) = app
        .config()
        .app
        .windows
        .iter()
        .find(|w| w.label == "main")
        .or_else(|| app.config().app.windows.first())
        .cloned()
    {
        cfg.title = title.to_string();
        return tauri::WebviewWindowBuilder::from_config(app, &cfg)?.build();
    }
    tauri::WebviewWindowBuilder::new(app, "main", tauri::WebviewUrl::default())
        .title(title)
        .inner_size(1240.0, 780.0)
        .min_inner_size(960.0, 640.0)
        .resizable(true)
        .center()
        .build()
}

pub(crate) fn restore_or_create_main_window(app: &AppHandle) {
    if let Some(w) = app.get_webview_window("main") {
        if let Some(locale) = app.try_state::<Arc<TrayLocale>>() {
            apply_window_title(&w, &locale.get());
        }
        let _ = w.unminimize();
        let _ = w.show();
        let _ = w.set_focus();
        flush_dirty_ui(app, &w);
        return;
    }

    match build_main_window(app) {
        Ok(win) => {
            // The recreated frontend performs a fresh initial-state pull on bootstrap,
            // so clear any stale dirty flag from before the window was destroyed.
            if let Some(gate) = app.try_state::<Arc<UiDeliveryGate>>() {
                let _ = gate.take_dirty();
            }
            apply_window_icon(&win);
            if let Some(locale) = app.try_state::<Arc<TrayLocale>>() {
                apply_window_title(&win, &locale.get());
            }
            let _ = win.show();
            let _ = win.set_focus();
        }
        Err(err) => {
            log_activity_error(app, format!("Failed to recreate main window: {err}"));
        }
    }
}

fn resolve_chain_hops(
    proxy: &ProxyConfig,
    all_proxies: &[ProxyConfig],
) -> Result<Vec<ProxyConfig>, String> {
    let hop_ids = proxy.chain.as_deref().unwrap_or(&[]);
    if hop_ids.len() < 2 {
        return Err("Proxy chain must contain at least 2 hops.".into());
    }
    let mut hops = Vec::with_capacity(hop_ids.len());
    for hop_id in hop_ids {
        let hop = all_proxies
            .iter()
            .find(|p| p.id == *hop_id)
            .ok_or_else(|| format!("Proxy chain references missing hop '{hop_id}'."))?;
        if hop.proxy_type.eq_ignore_ascii_case("chain") {
            return Err(format!(
                "Nested proxy chain hop '{hop_id}' is not supported."
            ));
        }
        hops.push(hop.clone());
    }
    Ok(hops)
}

#[tauri::command]
fn pb_get_initial_state(state: State<'_, Arc<AppController>>) -> serde_json::Value {
    state.initial_state_json()
}

#[tauri::command]
fn pb_refresh_engine_status(
    reconnect: Option<bool>,
    app: AppHandle,
    state: State<'_, Arc<AppController>>,
) -> Result<serde_json::Value, String> {
    let res = state.refresh_engine_status(reconnect.unwrap_or(false));
    refresh_tray_menu(&app);
    res
}

#[tauri::command]
fn pb_set_engine_enabled(
    enabled: bool,
    app: AppHandle,
    state: State<'_, Arc<AppController>>,
) -> Result<serde_json::Value, String> {
    let res = state.set_engine_enabled(enabled);
    refresh_tray_menu(&app);
    res
}

#[tauri::command]
fn pb_update_setting(
    key: String,
    value: serde_json::Value,
    #[allow(non_snake_case)] expectedProfile: Option<String>,
    #[allow(non_snake_case)] expectedRevision: Option<u64>,
    app: AppHandle,
    state: State<'_, Arc<AppController>>,
) -> Result<serde_json::Value, String> {
    let is_tray_flag = key == "dnsEnabled" || key == "trafficLogging";
    let res = state.update_setting_checked(key, value, expectedProfile.as_deref(), expectedRevision);
    if is_tray_flag {
        refresh_tray_menu(&app);
    }
    res
}

#[tauri::command]
fn pb_set_app_locale(
    locale: String,
    app: AppHandle,
    tray_locale: State<'_, Arc<TrayLocale>>,
) -> serde_json::Value {
    let normalized = tray_locale.set(&locale);
    if let Some(win) = app.get_webview_window("main") {
        apply_window_title(&win, normalized);
    }
    refresh_tray_menu(&app);
    serde_json::json!({ "ok": true, "locale": normalized })
}

#[tauri::command]
fn pb_set_window_theme(
    theme: String,
    window: tauri::WebviewWindow,
) -> Result<serde_json::Value, String> {
    let target = match theme.as_str() {
        "light" => Some(tauri::Theme::Light),
        "dark" => Some(tauri::Theme::Dark),
        "system" => None,
        _ => return Err(format!("Unsupported theme '{theme}'")),
    };
    let _ = window.set_theme(target);
    let resolved = match window.theme() {
        Ok(tauri::Theme::Dark) => "dark",
        Ok(tauri::Theme::Light) => "light",
        _ => if theme == "dark" { "dark" } else { "light" },
    };
    Ok(serde_json::json!({ "ok": true, "resolved": resolved }))
}

#[tauri::command]
fn pb_switch_profile(
    name: String,
    app: AppHandle,
    state: State<'_, Arc<AppController>>,
) -> Result<serde_json::Value, String> {
    let res = state.switch_profile(name);
    refresh_tray_menu(&app);
    res
}

#[tauri::command]
fn pb_create_profile(
    name: String,
    #[allow(non_snake_case)] duplicateFrom: Option<String>,
    app: AppHandle,
    state: State<'_, Arc<AppController>>,
) -> Result<serde_json::Value, String> {
    let res = state.create_profile(name, duplicateFrom);
    refresh_tray_menu(&app);
    res
}

#[tauri::command]
fn pb_rename_profile(
    #[allow(non_snake_case)] oldName: String,
    #[allow(non_snake_case)] newName: String,
    app: AppHandle,
    state: State<'_, Arc<AppController>>,
) -> Result<serde_json::Value, String> {
    let res = state.rename_profile(oldName, newName);
    refresh_tray_menu(&app);
    res
}

#[tauri::command]
fn pb_delete_profile(
    name: String,
    app: AppHandle,
    state: State<'_, Arc<AppController>>,
) -> Result<serde_json::Value, String> {
    let res = state.delete_profile(name);
    refresh_tray_menu(&app);
    res
}

#[tauri::command]
fn pb_reset_corrupted_settings(
    app: AppHandle,
    state: State<'_, Arc<AppController>>,
) -> Result<serde_json::Value, String> {
    let res = state.reset_corrupted_settings();
    refresh_tray_menu(&app);
    res
}

#[tauri::command]
fn pb_import_profile(
    #[allow(non_snake_case)] jsonString: String,
    app: AppHandle,
    state: State<'_, Arc<AppController>>,
) -> Result<serde_json::Value, String> {
    let res = state.import_profile(jsonString);
    refresh_tray_menu(&app);
    res
}

#[tauri::command]
fn pb_save_rules(
    expected_revision: u64,
    #[allow(non_snake_case)] expectedProfile: Option<String>,
    rules: Vec<ProxyRule>,
    state: State<'_, Arc<AppController>>,
) -> Result<serde_json::Value, String> {
    state.save_rules_checked(rules, expected_revision, expectedProfile.as_deref())
}

#[tauri::command]
fn pb_save_proxies(
    expected_revision: u64,
    #[allow(non_snake_case)] expectedProfile: Option<String>,
    proxies: Vec<ProxyConfig>,
    #[allow(non_snake_case)] defaultProxyId: Option<String>,
    app: AppHandle,
    state: State<'_, Arc<AppController>>,
) -> Result<serde_json::Value, String> {
    let res = state.save_proxies_checked(proxies, defaultProxyId, expected_revision, expectedProfile.as_deref());
    refresh_tray_menu(&app);
    res
}

#[tauri::command]
fn pb_save_log_filters(
    filters: Vec<LogFilter>,
    #[allow(non_snake_case)] expectedProfile: Option<String>,
    #[allow(non_snake_case)] expectedRevision: Option<u64>,
    state: State<'_, Arc<AppController>>,
) -> Result<serde_json::Value, String> {
    state.save_log_filters_checked(filters, expectedRevision, expectedProfile.as_deref())
}

#[tauri::command]
async fn pb_test_proxy(
    proxy: ProxyConfig,
    #[allow(non_snake_case)] targetHost: Option<String>,
    #[allow(non_snake_case)] targetPort: Option<u16>,
    #[allow(non_snake_case)] checkExitIp: Option<bool>,
    #[allow(non_snake_case)] exitIpEndpoint: Option<String>,
    app: AppHandle,
    state: State<'_, Arc<AppController>>,
) -> Result<ProxyTestResult, String> {
    let settings = state.settings.lock().unwrap().clone();
    let host = targetHost.unwrap_or_else(|| "www.google.com".to_string());
    let port = targetPort.unwrap_or(80);
    let check_ip = checkExitIp.unwrap_or(settings.exit_ip_check_enabled);
    let endpoint = exitIpEndpoint.unwrap_or(settings.exit_ip_endpoint);
    let health_snap = state.health_snapshot(&proxy);
    let pid = proxy.id.clone();

    let is_chain = proxy.proxy_type.eq_ignore_ascii_case("chain");
    let chain_hops = if is_chain {
        let all_proxies = state
            .active
            .lock()
            .map_err(|_| "Active profile lock poisoned".to_string())?
            .proxies
            .clone();
        Some(resolve_chain_hops(&proxy, &all_proxies)?)
    } else {
        None
    };

    let result = tauri::async_runtime::spawn_blocking(move || match chain_hops {
        Some(hops) => proxy_tester::test_proxy_chain(&hops, &host, port, check_ip, &endpoint),
        None => proxy_tester::test_proxy(&proxy, &host, port, check_ip, &endpoint),
    })
    .await
    .map_err(|e| e.to_string())?;

    // Drop stale health writes if profile or routing revision changed while testing.
    state.record_health_if_current(pid, result.clone(), &health_snap);
    refresh_tray_menu(&app);
    Ok(result)
}

#[tauri::command]
fn pb_list_running_apps(state: State<'_, Arc<AppController>>) -> Vec<RunningApp> {
    state.list_running_apps()
}

#[tauri::command]
fn pb_pick_app_file() -> Option<PickedApp> {
    let file = rfd::FileDialog::new().pick_file()?;
    let name = file
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("app")
        .to_string();
    let exe = file
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(&name)
        .to_string();
    let full = file.to_string_lossy().to_string();
    Some(PickedApp {
        name,
        process: exe.clone(),
        patterns: vec![exe, full],
    })
}

#[tauri::command]
fn pb_clear_connections(state: State<'_, Arc<AppController>>) -> Result<serde_json::Value, String> {
    state.clear_connections()?;
    Ok(serde_json::json!({ "ok": true }))
}

#[tauri::command]
fn pb_clear_activity(state: State<'_, Arc<AppController>>) -> serde_json::Value {
    state.activity_logs.lock().unwrap().clear();
    serde_json::json!({ "ok": true })
}

#[tauri::command]
fn pb_check_updates() -> UpdateInfo {
    UpdateInfo {
        status: "unsupported".to_string(),
        is_update_available: false,
        latest_version: env!("CARGO_PKG_VERSION").to_string(),
        download_url: None,
        error: Some("Automatic update checks are not yet configured for this build.".to_string()),
    }
}

pub fn run() {
    let mut single_instance = match single_instance::SingleInstanceGuard::acquire() {
        single_instance::AcquireOutcome::Primary(guard) => guard,
        single_instance::AcquireOutcome::Secondary => return,
    };

    let app = tauri::Builder::default()
        .setup(move |app| {
            if let Some(mut guard) = single_instance.take() {
                let app_for_activate = app.handle().clone();
                guard.start_listener(move || {
                    let handle = app_for_activate.clone();
                    let _ = app_for_activate.run_on_main_thread(move || {
                        restore_or_create_main_window(&handle);
                    });
                });
                app.manage(guard);
            }
            #[cfg(windows)]
            let store = std::env::var_os("PROXYVANE_E2E_CONFIG_ROOT")
                .map(|root| ProfileStore::open_in(std::path::PathBuf::from(root)))
                .unwrap_or_else(ProfileStore::open);
            #[cfg(not(windows))]
            let store = ProfileStore::open();
            let root_match = std::env::var("PROXYVANE_E2E_EXPECTED_ROOT").ok()
                .map(|expected| store.root_matches_for_test(std::path::Path::new(&expected)));
            e2e_startup("profile_store_open", &format!("root_match={}", root_match.map(|v| if v { "true" } else { "false" }).unwrap_or("unset")));
            let connections = Arc::new(Mutex::new(Vec::<ConnectionLog>::new()));
            let activity_logs = Arc::new(Mutex::new(Vec::<ActivityLog>::new()));

            let conn_buf = Arc::clone(&connections);
            let app_for_conn = app.handle().clone();
            let on_conn = Arc::new(move |entry: ConnectionLog| {
                if let Some(ctrl) = app_for_conn.try_state::<Arc<AppController>>() {
                    let filters = ctrl.active_log_filters();
                    if !filters.is_empty() && !LogFilter::passes(&filters, &entry) {
                        return;
                    }
                }
                if let Ok(mut list) = conn_buf.lock() {
                    list.push(entry.clone());
                    if list.len() > 4000 {
                        let drain = list.len() - 3200;
                        list.drain(0..drain);
                    }
                }
                push_event(&app_for_conn, "connections_batch", &serde_json::json!([entry]));
            });

            let log_buf = Arc::clone(&activity_logs);
            let app_for_log = app.handle().clone();
            let on_log = Arc::new(move |entry: ActivityLog| {
                if let Ok(mut list) = log_buf.lock() {
                    list.push(entry.clone());
                    if list.len() > 500 {
                        let drain = list.len() - 400;
                        list.drain(0..drain);
                    }
                }
                push_event(
                    &app_for_log,
                    "activity",
                    &serde_json::to_value(entry).unwrap_or_default(),
                );
            });

            let app_for_status = app.handle().clone();
            let on_status = Arc::new(move |st: EngineStateInfo| {
                if let Some(ctrl) = app_for_status.try_state::<Arc<AppController>>() {
                    ctrl.update_engine_state(st.clone());
                }
                push_event(
                    &app_for_status,
                    "state_patch",
                    &AppController::engine_state_json(&st),
                );
                refresh_tray_menu(&app_for_status);
            });

            let engine = EngineClient::connect(on_conn, on_log, on_status);
            let connect_state = engine.status();
            e2e_startup("ipc_connect", &format!("connected={} {}", connect_state.connected, e2e_ipc_error(connect_state.error.as_deref())));
            let controller = Arc::new(AppController::initialize(
                store,
                engine,
                connections,
                activity_logs,
            ));
            let exit_gate = Arc::new(AppExitGate::new());
            let tray_locale = Arc::new(TrayLocale::new());
            app.manage(controller.clone());
            app.manage(Arc::new(UiDeliveryGate::new()));
            app.manage(exit_gate.clone());
            app.manage(tray_locale.clone());

            // System Tray Icon & Bilingual Dynamic Quick Control Menu
            let (menu, tooltip) = build_tray_menu(app.handle(), &controller, &tray_locale.get())?;

            let tray_ctrl = controller.clone();
            let tray_exit_gate = exit_gate.clone();
            let mut tray_builder = TrayIconBuilder::with_id(MAIN_TRAY_ID)
                .menu(&menu)
                .tooltip(tooltip)
                .show_menu_on_left_click(false)
                .on_tray_icon_event(|tray, event| {
                    if let TrayIconEvent::Click {
                        button: MouseButton::Left,
                        button_state: MouseButtonState::Up,
                        ..
                    } = event
                    {
                        restore_or_create_main_window(tray.app_handle());
                    }
                })
                .on_menu_event(move |app, event| {
                    handle_tray_menu_event(app, event.id.as_ref(), &tray_ctrl, &tray_exit_gate);
                });
            if let Ok(icon) = tauri::image::Image::from_bytes(include_bytes!("../icons/32x32.png")) {
                tray_builder = tray_builder.icon(icon);
            } else if let Some(icon) = app.default_window_icon().cloned() {
                tray_builder = tray_builder.icon(icon);
            }
            tray_builder.build(app)?;

            if let Some(win) = app.get_webview_window("main") {
                apply_window_icon(&win);
                apply_window_title(&win, &tray_locale.get());
            }

            Ok(())
        })
        .on_window_event(|window, event| match event {
            WindowEvent::CloseRequested { .. } => {
                let app_handle = window.app_handle();
                let ctrl = app_handle.state::<Arc<AppController>>();
                let close_to_tray = ctrl
                    .settings
                    .lock()
                    .map(|s| s.close_to_tray)
                    .unwrap_or(false);
                match close_outcome(close_to_tray) {
                    CloseOutcome::DestroyToTray => {
                        // Allow the window to close so WebView2/WebKitGTK renderer
                        // processes are released while RunEvent::ExitRequested keeps
                        // the tray process alive.
                        if let Some(gate) = app_handle.try_state::<Arc<UiDeliveryGate>>() {
                            let _ = gate.take_dirty();
                        }
                    }
                    CloseOutcome::QuitApp => {
                        if let Some(gate) = app_handle.try_state::<Arc<AppExitGate>>() {
                            gate.mark_exiting();
                        }
                        ctrl.handle_app_quit();
                    }
                }
            }
            WindowEvent::Focused(true) => {
                let visible = window.is_visible().unwrap_or(false);
                let minimized = window.is_minimized().unwrap_or(false);
                if UiDeliveryGate::should_deliver(visible, minimized) {
                    if let Some(w) = window.app_handle().get_webview_window(window.label()) {
                        flush_dirty_ui(window.app_handle(), &w);
                    }
                }
            }
            _ => {}
        })
        .invoke_handler(tauri::generate_handler![
            pb_get_initial_state,
            pb_refresh_engine_status,
            pb_set_engine_enabled,
            pb_update_setting,
            pb_switch_profile,
            pb_create_profile,
            pb_rename_profile,
            pb_delete_profile,
            pb_reset_corrupted_settings,
            pb_import_profile,
            pb_save_rules,
            pb_save_proxies,
            pb_save_log_filters,
            pb_test_proxy,
            pb_list_running_apps,
            pb_pick_app_file,
            pb_clear_connections,
            pb_clear_activity,
            pb_check_updates,
            pb_set_window_theme,
            pb_set_app_locale,
        ])
        .build(tauri::generate_context!())
        .expect("error while building ProxyVane desktop application");

    app.run(|app_handle, event| {
        if let tauri::RunEvent::ExitRequested { api, code, .. } = event {
            if let Some(gate) = app_handle.try_state::<Arc<AppExitGate>>() {
                if gate.should_prevent_exit(code) {
                    api.prevent_exit();
                }
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn proxy_fixture(id: &str, proxy_type: &str, chain: Option<Vec<&str>>) -> ProxyConfig {
        ProxyConfig {
            id: id.into(),
            name: id.into(),
            proxy_type: proxy_type.into(),
            host: "127.0.0.1".into(),
            port: 1080,
            username: String::new(),
            password: String::new(),
            send_domain: true,
            chain: chain.map(|ids| ids.into_iter().map(str::to_owned).collect()),
            health: None,
        }
    }

    #[test]
    fn exit_gate_prevents_exit_only_for_window_destruction_while_idle() {
        let gate = AppExitGate::new();
        assert!(!gate.is_exiting());
        assert!(gate.should_prevent_exit(None));
        assert!(!gate.should_prevent_exit(Some(0)));

        gate.mark_exiting();
        assert!(gate.is_exiting());
        assert!(!gate.should_prevent_exit(None));
        assert!(!gate.should_prevent_exit(Some(0)));
    }

    #[test]
    fn app_title_matches_active_locale() {
        assert_eq!(app_title_for_locale("zh-CN"), "寻风");
        assert_eq!(app_title_for_locale("zh"), "寻风");
        assert_eq!(app_title_for_locale("en"), "ProxyVane");
        assert_eq!(app_title_for_locale("en-US"), "ProxyVane");
    }

    #[test]
    fn close_outcome_destroys_window_only_when_closing_to_tray() {
        assert_eq!(close_outcome(true), CloseOutcome::DestroyToTray);
        assert_eq!(close_outcome(false), CloseOutcome::QuitApp);
    }

    #[test]
    fn ui_delivery_gate_tracks_suppressed_events_when_hidden_or_minimized() {
        assert!(UiDeliveryGate::should_deliver(true, false));
        assert!(!UiDeliveryGate::should_deliver(false, false));
        assert!(!UiDeliveryGate::should_deliver(true, true));

        let gate = UiDeliveryGate::new();
        assert!(!gate.take_dirty());
        gate.note_suppressed();
        assert!(gate.take_dirty());
        assert!(!gate.take_dirty());
    }

    #[test]
    fn resolve_chain_hops_validates_length_missing_and_nested_chains() {
        let hop_a = proxy_fixture("a", "socks5", None);
        let hop_b = proxy_fixture("b", "http", None);
        let nested = proxy_fixture("nested", "chain", Some(vec!["a", "b"]));
        let all = vec![hop_a.clone(), hop_b.clone(), nested];

        let valid = proxy_fixture("c1", "chain", Some(vec!["a", "b"]));
        let resolved = resolve_chain_hops(&valid, &all).expect("2-hop chain resolves");
        assert_eq!(resolved.len(), 2);
        assert_eq!(resolved[0].id, "a");
        assert_eq!(resolved[1].id, "b");

        let too_short = proxy_fixture("c2", "chain", Some(vec!["a"]));
        assert!(resolve_chain_hops(&too_short, &all).is_err());

        let missing = proxy_fixture("c3", "chain", Some(vec!["a", "missing"]));
        assert!(resolve_chain_hops(&missing, &all).is_err());

        let with_nested = proxy_fixture("c4", "chain", Some(vec!["a", "nested"]));
        assert!(resolve_chain_hops(&with_nested, &all).is_err());
    }
}
