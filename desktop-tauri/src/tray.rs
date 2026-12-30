use crate::controller::{effective_proxy_fingerprint, AppController};
use crate::models::{ActivityLog, EngineStateInfo, EngineStatus, ProxyConfig};
use crate::{push_event, restore_or_create_main_window, AppExitGate};
use std::sync::{Arc, Mutex};
use tauri::menu::{CheckMenuItem, IsMenuItem, Menu, MenuItem, PredefinedMenuItem, Submenu};
use tauri::{AppHandle, Manager, Wry};

pub const MAIN_TRAY_ID: &str = "main-tray";

pub struct TrayLocale {
    locale: Mutex<String>,
}

impl TrayLocale {
    pub fn new() -> Self {
        Self {
            locale: Mutex::new("zh-CN".to_string()),
        }
    }

    pub fn set(&self, raw: &str) -> &'static str {
        let normalized = normalize_locale(raw);
        if let Ok(mut guard) = self.locale.lock() {
            *guard = normalized.to_string();
        }
        normalized
    }

    pub fn get(&self) -> String {
        self.locale
            .lock()
            .map(|g| g.clone())
            .unwrap_or_else(|_| "zh-CN".to_string())
    }
}

pub fn normalize_locale(raw: &str) -> &'static str {
    if raw.trim().to_ascii_lowercase().starts_with("zh") {
        "zh-CN"
    } else {
        "en"
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TrayStrings {
    pub is_zh: bool,
    pub app_name: &'static str,
    pub status_running: &'static str,
    pub status_paused: &'static str,
    pub status_starting: &'static str,
    pub status_disconnected: &'static str,
    pub status_failed: &'static str,
    pub tooltip_running: &'static str,
    pub tooltip_paused: &'static str,
    pub tooltip_starting: &'static str,
    pub tooltip_disconnected: &'static str,
    pub tooltip_failed: &'static str,
    pub pause_proxy: &'static str,
    pub resume_proxy: &'static str,
    pub reconnect_engine: &'static str,
    pub default_proxy: &'static str,
    pub no_proxies: &'static str,
    pub profile: &'static str,
    pub dns_matching: &'static str,
    pub traffic_logging: &'static str,
    pub open_main: &'static str,
    pub quit_app: &'static str,
}

const ZH_STRINGS: TrayStrings = TrayStrings {
    is_zh: true,
    app_name: "寻风",
    status_running: "● 代理运行中",
    status_paused: "○ 代理已暂停（全部直连）",
    status_starting: "● 引擎启动中…",
    status_disconnected: "× 引擎未连接",
    status_failed: "× 引擎启动失败",
    tooltip_running: "代理运行中",
    tooltip_paused: "已暂停",
    tooltip_starting: "启动中",
    tooltip_disconnected: "未连接",
    tooltip_failed: "引擎异常",
    pause_proxy: "暂停代理",
    resume_proxy: "恢复代理",
    reconnect_engine: "重新连接引擎",
    default_proxy: "默认代理",
    no_proxies: "尚未配置代理节点",
    profile: "配置方案",
    dns_matching: "DNS 域名匹配",
    traffic_logging: "流量日志记录",
    open_main: "打开主界面",
    quit_app: "退出寻风",
};

const EN_STRINGS: TrayStrings = TrayStrings {
    is_zh: false,
    app_name: "ProxyVane",
    status_running: "● Routing Active",
    status_paused: "○ Paused (All Direct)",
    status_starting: "● Starting…",
    status_disconnected: "× Engine Disconnected",
    status_failed: "× Engine Error",
    tooltip_running: "Routing Active",
    tooltip_paused: "Paused",
    tooltip_starting: "Starting",
    tooltip_disconnected: "Disconnected",
    tooltip_failed: "Engine Error",
    pause_proxy: "Pause Proxy",
    resume_proxy: "Resume Proxy",
    reconnect_engine: "Reconnect Engine",
    default_proxy: "Default Proxy",
    no_proxies: "No Proxies Configured",
    profile: "Profile",
    dns_matching: "DNS Domain Matching",
    traffic_logging: "Traffic Logging",
    open_main: "Open ProxyVane",
    quit_app: "Quit ProxyVane",
};

pub fn tray_strings(locale: &str) -> &'static TrayStrings {
    if normalize_locale(locale) == "zh-CN" {
        &ZH_STRINGS
    } else {
        &EN_STRINGS
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayPrimaryAction {
    Pause,
    Resume,
    Reconnect,
    Starting,
}

pub fn describe_engine_for_tray(
    st: &EngineStateInfo,
    s: &'static TrayStrings,
) -> (&'static str, &'static str, &'static str, TrayPrimaryAction) {
    match st.status {
        EngineStatus::Running => (
            s.status_running,
            s.tooltip_running,
            s.pause_proxy,
            TrayPrimaryAction::Pause,
        ),
        EngineStatus::Stopped => (
            s.status_paused,
            s.tooltip_paused,
            s.resume_proxy,
            TrayPrimaryAction::Resume,
        ),
        EngineStatus::Starting => (
            s.status_starting,
            s.tooltip_starting,
            s.pause_proxy,
            TrayPrimaryAction::Starting,
        ),
        EngineStatus::Disconnected => (
            s.status_disconnected,
            s.tooltip_disconnected,
            s.reconnect_engine,
            TrayPrimaryAction::Reconnect,
        ),
        EngineStatus::Failed => (
            s.status_failed,
            s.tooltip_failed,
            if st.connected {
                s.resume_proxy
            } else {
                s.reconnect_engine
            },
            if st.connected {
                TrayPrimaryAction::Resume
            } else {
                TrayPrimaryAction::Reconnect
            },
        ),
    }
}

pub fn proxy_menu_label(p: &ProxyConfig, latency_ms: Option<u32>, is_zh: bool) -> String {
    let base = if !p.name.trim().is_empty() {
        p.name.trim().to_string()
    } else if p.proxy_type.eq_ignore_ascii_case("chain") {
        let hops = p.chain.as_ref().map(|c| c.len()).unwrap_or(0);
        if is_zh {
            format!("链式代理 ({hops} 跳)")
        } else {
            format!("Chain ({hops} hops)")
        }
    } else {
        format!(
            "{} {}:{}",
            p.proxy_type.to_ascii_uppercase(),
            p.host,
            p.port
        )
    };
    match latency_ms {
        Some(ms) => format!("{base} ({ms} ms)"),
        None => base,
    }
}

struct TraySnapshot {
    engine_state: EngineStateInfo,
    active_profile: String,
    profiles: Vec<String>,
    proxies: Vec<(String, String, bool)>,
    dns_enabled: bool,
    traffic_logging: bool,
}

fn capture_tray_snapshot(ctrl: &AppController, is_zh: bool) -> TraySnapshot {
    let engine_state = ctrl.engine_state.lock().unwrap().clone();
    let (active, health_map) = {
        let active = ctrl.active.lock().unwrap().clone();
        let health = ctrl.health_cache.lock().unwrap().clone();
        (active, health)
    };

    let mut profiles = ctrl.store.list_profiles();
    if !profiles.contains(&active.name) {
        profiles.insert(0, active.name.clone());
    }

    let effective_default_id = active
        .default_proxy_id
        .as_deref()
        .filter(|id| active.proxies.iter().any(|p| p.id == *id))
        .or_else(|| active.proxies.first().map(|p| p.id.as_str()))
        .map(str::to_owned);

    let proxies = active
        .proxies
        .iter()
        .map(|p| {
            let fp = effective_proxy_fingerprint(p, &active.proxies);
            let latency_ms = health_map
                .get(&p.id)
                .filter(|(cached_fp, _)| *cached_fp == fp)
                .and_then(|(_, res)| res.latency_ms);
            let is_default = effective_default_id.as_deref() == Some(p.id.as_str());
            (p.id.clone(), proxy_menu_label(p, latency_ms, is_zh), is_default)
        })
        .collect();

    TraySnapshot {
        engine_state,
        active_profile: active.name,
        profiles,
        proxies,
        dns_enabled: active.dns_enabled,
        traffic_logging: active.traffic_logging,
    }
}

pub fn build_tray_menu(
    app: &AppHandle<Wry>,
    ctrl: &AppController,
    locale: &str,
) -> tauri::Result<(Menu<Wry>, String)> {
    let s = tray_strings(locale);
    let snap = capture_tray_snapshot(ctrl, s.is_zh);
    let (status_text, tooltip_status, toggle_text, action_kind) =
        describe_engine_for_tray(&snap.engine_state, s);

    let status_item = MenuItem::with_id(app, "status", status_text, false, None::<&str>)?;
    let toggle_item = MenuItem::with_id(
        app,
        "toggle",
        toggle_text,
        !matches!(action_kind, TrayPrimaryAction::Starting),
        None::<&str>,
    )?;
    let sep1 = PredefinedMenuItem::separator(app)?;

    // Default Proxy submenu
    let proxy_submenu = if snap.proxies.is_empty() {
        let empty_item = MenuItem::with_id(app, "proxy_empty", s.no_proxies, false, None::<&str>)?;
        Submenu::with_id_and_items(
            app,
            "default_proxy_menu",
            s.default_proxy,
            true,
            &[&empty_item],
        )?
    } else {
        let mut owned: Vec<CheckMenuItem<Wry>> = Vec::with_capacity(snap.proxies.len());
        for (id, label, checked) in &snap.proxies {
            owned.push(CheckMenuItem::with_id(
                app,
                format!("proxy:{id}"),
                label,
                true,
                *checked,
                None::<&str>,
            )?);
        }
        let refs: Vec<&dyn IsMenuItem<Wry>> = owned.iter().map(|i| i as &dyn IsMenuItem<Wry>).collect();
        Submenu::with_id_and_items(app, "default_proxy_menu", s.default_proxy, true, &refs)?
    };

    // Profile submenu
    let profile_submenu = {
        let mut owned: Vec<CheckMenuItem<Wry>> = Vec::with_capacity(snap.profiles.len());
        for name in &snap.profiles {
            owned.push(CheckMenuItem::with_id(
                app,
                format!("profile:{name}"),
                name,
                true,
                *name == snap.active_profile,
                None::<&str>,
            )?);
        }
        let refs: Vec<&dyn IsMenuItem<Wry>> = owned.iter().map(|i| i as &dyn IsMenuItem<Wry>).collect();
        Submenu::with_id_and_items(app, "profile_menu", s.profile, true, &refs)?
    };

    let sep2 = PredefinedMenuItem::separator(app)?;
    let dns_item = CheckMenuItem::with_id(
        app,
        "toggle_dns",
        s.dns_matching,
        true,
        snap.dns_enabled,
        None::<&str>,
    )?;
    let log_item = CheckMenuItem::with_id(
        app,
        "toggle_logging",
        s.traffic_logging,
        true,
        snap.traffic_logging,
        None::<&str>,
    )?;

    let sep3 = PredefinedMenuItem::separator(app)?;
    let open_item = MenuItem::with_id(app, "open", s.open_main, true, None::<&str>)?;
    let quit_item = MenuItem::with_id(app, "quit", s.quit_app, true, None::<&str>)?;

    let menu = Menu::with_items(
        app,
        &[
            &status_item,
            &toggle_item,
            &sep1,
            &proxy_submenu,
            &profile_submenu,
            &sep2,
            &dns_item,
            &log_item,
            &sep3,
            &open_item,
            &quit_item,
        ],
    )?;

    let tooltip = format!("{} — {} ({})", s.app_name, tooltip_status, snap.active_profile);
    Ok((menu, tooltip))
}

pub fn refresh_tray_menu(app: &AppHandle<Wry>) {
    if app.tray_by_id(MAIN_TRAY_ID).is_none() {
        return;
    }
    let app_handle = app.clone();
    let _ = app.run_on_main_thread(move || {
        let Some(tray) = app_handle.tray_by_id(MAIN_TRAY_ID) else {
            return;
        };
        let Some(ctrl) = app_handle.try_state::<Arc<AppController>>() else {
            return;
        };
        let locale = app_handle
            .try_state::<Arc<TrayLocale>>()
            .map(|l| l.get())
            .unwrap_or_else(|| "zh-CN".to_string());
        if let Ok((menu, tooltip)) = build_tray_menu(&app_handle, &ctrl, &locale) {
            let _ = tray.set_menu(Some(menu));
            let _ = tray.set_tooltip(Some(tooltip));
        }
    });
}

fn push_tray_error(app: &AppHandle<Wry>, ctrl: &AppController, message: String) {
    let entry = ActivityLog {
        id: chrono::Utc::now().timestamp_millis() as u64,
        timestamp: chrono::Local::now().format("%H:%M:%S").to_string(),
        level: "ERROR".into(),
        message,
    };
    if let Ok(mut logs) = ctrl.activity_logs.lock() {
        logs.push(entry.clone());
    }
    push_event(app, "activity", &serde_json::to_value(entry).unwrap_or_default());
}

pub fn handle_tray_menu_event(
    app: &AppHandle<Wry>,
    id: &str,
    ctrl: &Arc<AppController>,
    exit_gate: &Arc<AppExitGate>,
) {
    if id == "open" {
        restore_or_create_main_window(app);
        return;
    }
    if id == "quit" {
        exit_gate.mark_exiting();
        ctrl.handle_app_quit();
        app.exit(0);
        return;
    }

    let action_id = id.to_string();
    let app_handle = app.clone();
    let ctrl = Arc::clone(ctrl);
    std::thread::spawn(move || {
        let result = match action_id.as_str() {
            "toggle" => {
                let st = ctrl.engine_state.lock().unwrap().clone();
                let s = tray_strings("en");
                let (_, _, _, kind) = describe_engine_for_tray(&st, s);
                match kind {
                    TrayPrimaryAction::Pause => ctrl.set_engine_enabled(false),
                    TrayPrimaryAction::Resume => ctrl.set_engine_enabled(true),
                    TrayPrimaryAction::Reconnect => ctrl.refresh_engine_status(true),
                    TrayPrimaryAction::Starting => return,
                }
            }
            "toggle_dns" => ctrl.toggle_profile_flag("dnsEnabled"),
            "toggle_logging" => ctrl.toggle_profile_flag("trafficLogging"),
            other => {
                if let Some(proxy_id) = other.strip_prefix("proxy:") {
                    ctrl.set_default_proxy(proxy_id.to_string())
                } else if let Some(profile_name) = other.strip_prefix("profile:") {
                    let current_name = ctrl.active.lock().unwrap().name.clone();
                    if current_name == profile_name {
                        refresh_tray_menu(&app_handle);
                        return;
                    }
                    ctrl.switch_profile(profile_name.to_string())
                } else {
                    return;
                }
            }
        };

        match result {
            Ok(patch) => push_event(&app_handle, "state_patch", &patch),
            Err(err) => {
                let st = ctrl.engine_state.lock().unwrap().clone();
                push_event(&app_handle, "state_patch", &AppController::engine_state_json(&st));
                push_tray_error(&app_handle, &ctrl, format!("Tray action '{action_id}' failed: {err}"));
            }
        }
        refresh_tray_menu(&app_handle);
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tray_strings_follow_zh_and_en_locales() {
        assert_eq!(normalize_locale("zh-CN"), "zh-CN");
        assert_eq!(normalize_locale("zh_TW"), "zh-CN");
        assert_eq!(normalize_locale("en"), "en");
        assert_eq!(normalize_locale("en-US"), "en");

        let zh = tray_strings("zh-CN");
        assert!(zh.is_zh);
        assert_eq!(zh.open_main, "打开主界面");
        assert_eq!(zh.dns_matching, "DNS 域名匹配");
        assert_eq!(zh.quit_app, "退出寻风");

        let en = tray_strings("en");
        assert!(!en.is_zh);
        assert_eq!(en.open_main, "Open ProxyVane");
        assert_eq!(en.dns_matching, "DNS Domain Matching");
        assert_eq!(en.quit_app, "Quit ProxyVane");
    }

    #[test]
    fn describe_engine_for_tray_maps_all_states_to_accurate_actions() {
        let zh = tray_strings("zh-CN");
        assert_eq!(
            describe_engine_for_tray(&EngineStateInfo::running(), zh).3,
            TrayPrimaryAction::Pause
        );
        assert_eq!(
            describe_engine_for_tray(&EngineStateInfo::stopped(true, None), zh).3,
            TrayPrimaryAction::Resume
        );
        assert_eq!(
            describe_engine_for_tray(&EngineStateInfo::starting(), zh).3,
            TrayPrimaryAction::Starting
        );
        assert_eq!(
            describe_engine_for_tray(&EngineStateInfo::disconnected("offline"), zh).3,
            TrayPrimaryAction::Reconnect
        );
        assert_eq!(
            describe_engine_for_tray(&EngineStateInfo::failed(true, "windivert"), zh).3,
            TrayPrimaryAction::Resume
        );
        assert_eq!(
            describe_engine_for_tray(&EngineStateInfo::failed(false, "pipe"), zh).3,
            TrayPrimaryAction::Reconnect
        );
    }

    #[test]
    fn proxy_menu_label_formats_named_unnamed_chain_and_latency() {
        let named = ProxyConfig {
            id: "p1".into(),
            name: "FlClash".into(),
            proxy_type: "socks5".into(),
            host: "127.0.0.1".into(),
            port: 7890,
            username: String::new(),
            password: String::new(),
            send_domain: true,
            chain: None,
            health: None,
        };
        assert_eq!(proxy_menu_label(&named, Some(18), true), "FlClash (18 ms)");
        assert_eq!(proxy_menu_label(&named, None, false), "FlClash");

        let unnamed = ProxyConfig {
            name: String::new(),
            ..named.clone()
        };
        assert_eq!(
            proxy_menu_label(&unnamed, None, true),
            "SOCKS5 127.0.0.1:7890"
        );

        let chain = ProxyConfig {
            name: String::new(),
            proxy_type: "chain".into(),
            chain: Some(vec!["a".into(), "b".into()]),
            ..named
        };
        assert_eq!(proxy_menu_label(&chain, Some(120), true), "链式代理 (2 跳) (120 ms)");
        assert_eq!(proxy_menu_label(&chain, None, false), "Chain (2 hops)");
    }
}
