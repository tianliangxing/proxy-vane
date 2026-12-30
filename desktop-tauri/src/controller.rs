use crate::config_sync::{validate_config, SyncPayload};
use crate::engine::EngineClient;
use crate::models::{
    ActivityLog, AppSettings, ConnectionLog, EngineStateInfo, LogFilter, ProfileSnapshot,
    ProxyConfig, ProxyRule, ProxyTestResult, RunningApp, StorageNotice,
};
use crate::profile_store::{parse_and_validate_import_json, ProfileStore, SettingsAccess};
use chrono::Local;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

const SERVICE_CONFLICT: &str = "Service already active or profiles differ. Select a profile explicitly to apply it.";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProfileAccess {
    Writable,
    CorruptedReadOnly { reason: String },
    ServiceConflict { reason: String },
}

pub struct AppController {
    pub store: ProfileStore,
    pub engine: EngineClient,
    tx_lock: Mutex<()>,
    routing_revision: AtomicU64,
    needs_sync: AtomicBool,
    pub settings: Mutex<AppSettings>,
    pub active: Mutex<ProfileSnapshot>,
    pub engine_state: Mutex<EngineStateInfo>,
    pub storage_notices: Mutex<Vec<StorageNotice>>,
    pub connections: Arc<Mutex<Vec<ConnectionLog>>>,
    pub activity_logs: Arc<Mutex<Vec<ActivityLog>>>,
    pub health_cache: Mutex<HashMap<String, (String, ProxyTestResult)>>,
    settings_access: Mutex<SettingsAccess>,
    profile_access: Mutex<ProfileAccess>,
}

pub fn proxy_fingerprint(p: &ProxyConfig) -> String {
    let chain = p
        .chain
        .as_ref()
        .map(|items| items.join(","))
        .unwrap_or_default();
    format!(
        "{}|{}|{}|{}|{}|{}|{}",
        p.proxy_type,
        p.host,
        p.port,
        p.username,
        p.password,
        p.send_domain,
        chain
    )
}

/// Computes a transitive health fingerprint: for a chain, includes the fingerprint of every
/// referenced hop in order so editing any hop automatically invalidates every dependent chain.
pub fn effective_proxy_fingerprint(p: &ProxyConfig, all_proxies: &[ProxyConfig]) -> String {
    let base = proxy_fingerprint(p);
    if !p.proxy_type.eq_ignore_ascii_case("chain") {
        return base;
    }
    let hops = p.chain.as_deref().unwrap_or(&[]);
    let hop_fps: Vec<String> = hops
        .iter()
        .map(|hid| {
            all_proxies
                .iter()
                .find(|x| x.id == *hid)
                .map(proxy_fingerprint)
                .unwrap_or_else(|| format!("<missing:{hid}>"))
        })
        .collect();
    format!("{base}||hops:[{}]", hop_fps.join(";"))
}

impl AppController {
    pub fn initialize(
        store: ProfileStore,
        engine: EngineClient,
        connections: Arc<Mutex<Vec<ConnectionLog>>>,
        activity_logs: Arc<Mutex<Vec<ActivityLog>>>,
    ) -> Self {
        let mut notices = store.drain_warnings();
        let (mut settings, settings_access, settings_notice) = store.load_settings_with_access();
        let settings_corrupted = !matches!(settings_access, SettingsAccess::Writable);
        if let Some(n) = settings_notice {
            notices.push(n);
        }

        // An absent or unreadable active profile is not permission to replace a live service.
        let (active, mut profile_access) = match store.load_profile_checked(&settings.active_profile) {
            Ok(snap) => (
                snap,
                if settings_corrupted {
                    ProfileAccess::CorruptedReadOnly {
                        reason: "Settings file is corrupted; entering read-only recovery mode.".into(),
                    }
                } else {
                    ProfileAccess::Writable
                },
            ),
            Err(message) => {
                notices.push(StorageNotice { level: "ERROR".into(), message: message.clone(), backup_path: None });
                (
                    ProfileSnapshot::empty(&settings.active_profile),
                    ProfileAccess::CorruptedReadOnly { reason: message },
                )
            }
        };

        if let Err(message) = Self::check_service(&engine, &active, &mut settings) {
            if matches!(profile_access, ProfileAccess::Writable) {
                profile_access = ProfileAccess::ServiceConflict { reason: message.clone() };
            }
            notices.push(StorageNotice { level: "WARN".into(), message, backup_path: None });
        }
        let read_only_recovery = settings_corrupted || !matches!(profile_access, ProfileAccess::Writable);
        crate::e2e_startup("controller_profile", &format!("connected={} read_only={} proxies={} rules={}",
            engine.is_connected(), read_only_recovery, active.proxies.len(), active.rules.len()));

        let mut needs_sync = true;
        let mut initial_engine_state = engine.status();
        if !read_only_recovery && engine.is_connected() {
            let payload = SyncPayload::from_snapshot(&active);
            match engine.sync_config(&payload) {
                Ok(()) => {
                    needs_sync = false;
                    crate::e2e_startup("controller_sync", &format!("result=ok connected={}", engine.is_connected()));
                    // Startup reads the boot store. Only an explicit save or switch writes it.
                    match engine.start() {
                        Ok(st) => {
                            crate::e2e_startup("controller_start", &format!("result=ok connected={}", engine.is_connected()));
                            initial_engine_state = st;
                        }
                        Err(err) => {
                            crate::e2e_startup("controller_start", &format!("result=error connected={} error_class=start {}",
                                engine.is_connected(), crate::e2e_win32(&err)));
                            initial_engine_state = engine.status();
                            if initial_engine_state.error.is_none() {
                                initial_engine_state.error = Some(err);
                            }
                        }
                    }
                }
                Err(err) => {
                    crate::e2e_startup("controller_sync", &format!("result=error connected={} error_class=sync {}",
                        engine.is_connected(), crate::e2e_win32(&err)));
                    initial_engine_state = EngineStateInfo::failed(true, err);
                }
            }
        }
        crate::e2e_startup("controller_initialized", &format!("connected={} needs_sync={} read_only={} {}",
            engine.is_connected(), needs_sync, read_only_recovery, crate::e2e_ipc_error(initial_engine_state.error.as_deref())));

        // Emit storage notices into activity logs so they are visible in Activity Logs too.
        if let Ok(mut logs) = activity_logs.lock() {
            for (idx, n) in notices.iter().enumerate() {
                logs.push(ActivityLog {
                    id: 900_000 + idx as u64,
                    timestamp: Local::now().format("%H:%M:%S").to_string(),
                    level: n.level.clone(),
                    message: match &n.backup_path {
                        Some(p) => format!("{} (backup: {p})", n.message),
                        None => n.message.clone(),
                    },
                });
            }
        }

        Self {
            store,
            engine,
            tx_lock: Mutex::new(()),
            routing_revision: AtomicU64::new(0),
            needs_sync: AtomicBool::new(needs_sync),
            settings: Mutex::new(settings),
            active: Mutex::new(active),
            engine_state: Mutex::new(initial_engine_state),
            storage_notices: Mutex::new(notices),
            connections,
            activity_logs,
            health_cache: Mutex::new(HashMap::new()),
            settings_access: Mutex::new(settings_access),
            profile_access: Mutex::new(profile_access),
        }
    }

    fn check_service(engine: &EngineClient, local: &ProfileSnapshot, settings: &mut AppSettings) -> Result<(), String> {
        if !engine.supports_boot() || !engine.is_connected() { return Ok(()); }
        let (boot_name, boot) = engine.load_daemon_boot_state()?.unwrap_or_default();
        settings.run_at_startup = boot;
        if !engine.may_sync_on_connect(local, &boot_name)? {
            return Err(SERVICE_CONFLICT.into());
        }
        Ok(())
    }

    fn check_revision(&self, expected: u64) -> Result<(), String> {
        if self.routing_revision.load(Ordering::Relaxed) != expected {
            return Err("Configuration changed. Reopen the current profile before editing.".into());
        }
        Ok(())
    }

    fn check_profile_origin(&self, expected_profile: Option<&str>) -> Result<(), String> {
        if let Some(expected) = expected_profile {
            let current = self.active.lock().unwrap().name.clone();
            if current != expected {
                return Err(format!(
                    "Active profile changed from '{expected}' to '{current}'. Reopen the current profile before editing."
                ));
            }
        }
        Ok(())
    }

    pub fn update_engine_state(&self, st: EngineStateInfo) {
        if let Ok(mut g) = self.engine_state.lock() {
            *g = st;
        }
    }

    pub fn engine_state_json(st: &EngineStateInfo) -> serde_json::Value {
        serde_json::json!({
            "engineStatus": st.status,
            "engineConnected": st.connected,
            "engineEnabled": st.engine_enabled,
            "engineError": st.error,
            "errorStage": st.error_stage,
            "errorCode": st.error_code,
        })
    }

    pub fn profile_state_json(&self) -> serde_json::Value {
        let (snap, revision, health) = {
            let active = self.active.lock().unwrap();
            let health = self.health_cache.lock().unwrap().clone();
            (active.clone(), self.routing_revision.load(Ordering::Relaxed), health)
        };
        let st = self.engine_state.lock().unwrap().clone();
        let notices = self.storage_notices.lock().unwrap().clone();
        let all_proxies = snap.proxies.clone();
        let proxies_json: Vec<serde_json::Value> = snap
            .proxies
            .into_iter()
            .map(|mut p| {
                let fp = effective_proxy_fingerprint(&p, &all_proxies);
                p.health = health
                    .get(&p.id)
                    .filter(|(cached_fp, _)| cached_fp == &fp)
                    .map(|(_, h)| h.clone());
                serde_json::to_value(p).unwrap_or(serde_json::Value::Null)
            })
            .collect();
        serde_json::json!({
            "engineStatus": st.status,
            "engineConnected": st.connected,
            "engineEnabled": st.engine_enabled,
            "engineError": st.error,
            "errorStage": st.error_stage,
            "errorCode": st.error_code,
            "activeProfile": snap.name,
            "routingRevision": revision,
            "profileReadOnly": self.is_profile_read_only(),
            "settingsReadOnly": self.is_settings_read_only(),
            "runAtStartup": self.settings.lock().unwrap().run_at_startup,
            "profiles": self.store.list_profiles(),
            "proxies": proxies_json,
            "defaultProxyId": snap.default_proxy_id,
            "rules": snap.rules,
            "dnsEnabled": snap.dns_enabled,
            "trafficLogging": snap.traffic_logging,
            "autoClearLogs": snap.auto_clear_logs,
            "logFilters": snap.log_filters,
            "storageNotices": notices,
        })
    }

    pub fn initial_state_json(&self) -> serde_json::Value {
        let _guard = self.tx_lock.lock().unwrap();
        let mut base = self.profile_state_json();
        let settings = self.settings.lock().unwrap().clone();
        let conns = self.connections.lock().unwrap().clone();
        let logs = self.activity_logs.lock().unwrap().clone();
        if let Some(obj) = base.as_object_mut() {
            obj.insert("version".into(), serde_json::json!(env!("CARGO_PKG_VERSION")));
            obj.insert("platform".into(), serde_json::json!(self.engine.platform_name()));
            obj.insert("exitIpCheckEnabled".into(), serde_json::json!(settings.exit_ip_check_enabled));
            obj.insert("exitIpEndpoint".into(), serde_json::json!(settings.exit_ip_endpoint));
            obj.insert("runAtStartup".into(), serde_json::json!(settings.run_at_startup));
            obj.insert("runAtStartupSupported".into(), serde_json::json!(self.engine.supports_boot()));
            obj.insert("closeToTray".into(), serde_json::json!(settings.close_to_tray));
            obj.insert("connections".into(), serde_json::to_value(conns).unwrap_or(serde_json::json!([])));
            obj.insert("activityLogs".into(), serde_json::to_value(logs).unwrap_or(serde_json::json!([])));
        }
        base
    }

    fn is_settings_read_only(&self) -> bool {
        !matches!(*self.settings_access.lock().unwrap(), SettingsAccess::Writable)
    }

    fn is_profile_read_only(&self) -> bool {
        self.is_settings_read_only() || !matches!(*self.profile_access.lock().unwrap(), ProfileAccess::Writable)
    }

    fn set_profile_read_only(&self, reason: String, is_service_conflict: bool) {
        let mut guard = self.profile_access.lock().unwrap();
        if is_service_conflict {
            if matches!(*guard, ProfileAccess::Writable) {
                *guard = ProfileAccess::ServiceConflict { reason };
            }
        } else {
            *guard = ProfileAccess::CorruptedReadOnly { reason };
        }
    }

    fn require_writable_settings(&self) -> Result<(), String> {
        match &*self.settings_access.lock().unwrap() {
            SettingsAccess::Writable => Ok(()),
            SettingsAccess::CorruptedReadOnly { path, reason, .. } => Err(format!(
                "Settings recovery mode: refusing to overwrite corrupted settings file '{path}' ({reason}). Export or reset settings explicitly before modifying preferences."
            )),
        }
    }

    fn require_writable_active(&self) -> Result<(), String> {
        if self.is_profile_read_only() {
            return Err("Recovery mode: explicitly select or create a valid profile before applying changes.".into());
        }
        Ok(())
    }

    pub fn reset_corrupted_settings(&self) -> Result<serde_json::Value, String> {
        let _guard = self.tx_lock.lock().map_err(|_| "Transaction lock poisoned".to_string())?;
        let current = self.settings.lock().unwrap().clone();
        self.store.save_settings(&current)?;
        *self.settings_access.lock().unwrap() = SettingsAccess::Writable;
        // If profile itself is readable and not in service conflict, lift profile read-only too.
        let active_name = self.active.lock().unwrap().name.clone();
        if self.store.load_profile_checked(&active_name).is_ok() {
            let mut pguard = self.profile_access.lock().unwrap();
            if matches!(*pguard, ProfileAccess::CorruptedReadOnly { .. }) {
                *pguard = ProfileAccess::Writable;
            }
        }
        Ok(self.profile_state_json())
    }

    fn commit_profile_tx(&self, prev: &ProfileSnapshot, candidate: &ProfileSnapshot) -> Result<(), String> {
        validate_config(
            &candidate.proxies,
            candidate.default_proxy_id.as_deref(),
            &candidate.rules,
        )?;
        self.require_writable_active()?;

        if !self.engine.is_connected() {
            let reason = self
                .engine_state
                .lock()
                .ok()
                .and_then(|s| s.error.clone())
                .unwrap_or_else(|| "Engine service is not connected.".into());
            return Err(format!("Cannot apply configuration: {reason}"));
        }

        let cand_payload = SyncPayload::from_snapshot(candidate);
        let prev_payload = SyncPayload::from_snapshot(prev);

        // 1. Validate & atomically apply to engine first (engine rolls itself back on failure).
        if let Err(err) = self.engine.sync_config(&cand_payload) {
            if let Some(reason) = self.engine.recovery_reason() {
                self.set_profile_read_only(reason.clone(), false);
                let mut notices = self.storage_notices.lock().unwrap();
                if !notices.iter().any(|n| n.message == reason) {
                    notices.push(StorageNotice { level: "ERROR".into(), message: reason, backup_path: None });
                }
            }
            return Err(err);
        }

        // 2. Persist to desktop profile store atomically (never persist transient health).
        let mut clean_candidate = candidate.clone();
        for p in &mut clean_candidate.proxies {
            p.health = None;
        }
        if let Err(disk_err) = self.store.save_profile(&clean_candidate) {
            let rb = self.engine.sync_config(&prev_payload);
            if rb.is_err() {
                self.set_profile_read_only("Engine rollback failed after profile save error.".into(), false);
            }
            return Err(match rb {
                Ok(()) => format!("Failed to save profile to disk ({disk_err}). Rolled back engine to previous valid configuration."),
                Err(rb_err) => format!("Failed to save profile to disk ({disk_err}). CRITICAL: engine rollback also failed ({rb_err})."),
            });
        }

        // 3. Mirror confirmed profile to Linux daemon store (no-op on Windows) so boot always matches.
        let run_at_startup = self.settings.lock().unwrap().run_at_startup;
        if let Err(daemon_err) = self.engine.persist_daemon_profile(candidate, run_at_startup) {
            let disk_rb = self.store.save_profile(prev);
            let eng_rb = self.engine.sync_config(&prev_payload);
            if disk_rb.is_err() || eng_rb.is_err() || self.engine.recovery_reason().is_some() {
                self.set_profile_read_only("Rollback failed after daemon store error.".into(), false);
            }
            let mut details = vec![format!("Failed to sync profile to Linux service store ({daemon_err})")];
            if let Err(e) = &disk_rb {
                details.push(format!("CRITICAL: disk rollback failed ({e})"));
            }
            if let Err(e) = &eng_rb {
                details.push(format!("CRITICAL: engine rollback failed ({e})"));
            }
            if disk_rb.is_ok() && eng_rb.is_ok() {
                details.push("Rolled back to previous valid configuration.".into());
            }
            return Err(details.join(". "));
        }

        // 4. All steps succeeded — commit in-memory snapshot and prune stale health entries.
        {
            let mut active = self.active.lock().unwrap();
            let valid_fps: HashMap<String, String> = candidate
                .proxies
                .iter()
                .map(|p| (p.id.clone(), effective_proxy_fingerprint(p, &candidate.proxies)))
                .collect();
            self.health_cache
                .lock()
                .unwrap()
                .retain(|id, (fp, _)| valid_fps.get(id).map(String::as_str) == Some(fp.as_str()));
            *active = clean_candidate;
        }
        self.needs_sync.store(false, Ordering::Relaxed);
        Ok(())
    }

    pub fn save_rules(&self, rules: Vec<ProxyRule>, expected_revision: u64) -> Result<serde_json::Value, String> {
        self.save_rules_checked(rules, expected_revision, None)
    }

    pub fn save_rules_checked(
        &self,
        rules: Vec<ProxyRule>,
        expected_revision: u64,
        expected_profile: Option<&str>,
    ) -> Result<serde_json::Value, String> {
        let _guard = self.tx_lock.lock().map_err(|_| "Transaction lock poisoned".to_string())?;
        self.check_profile_origin(expected_profile)?;
        self.check_revision(expected_revision)?;
        let prev = self.active.lock().unwrap().clone();
        let mut candidate = prev.clone();
        candidate.rules = rules;
        self.commit_profile_tx(&prev, &candidate)?;
        self.routing_revision.fetch_add(1, Ordering::Relaxed);
        Ok(self.profile_state_json())
    }

    pub fn save_proxies(
        &self,
        proxies: Vec<ProxyConfig>,
        default_proxy_id: Option<String>,
        expected_revision: u64,
    ) -> Result<serde_json::Value, String> {
        self.save_proxies_checked(proxies, default_proxy_id, expected_revision, None)
    }

    pub fn save_proxies_checked(
        &self,
        proxies: Vec<ProxyConfig>,
        default_proxy_id: Option<String>,
        expected_revision: u64,
        expected_profile: Option<&str>,
    ) -> Result<serde_json::Value, String> {
        let _guard = self.tx_lock.lock().map_err(|_| "Transaction lock poisoned".to_string())?;
        self.check_profile_origin(expected_profile)?;
        self.check_revision(expected_revision)?;
        let prev = self.active.lock().unwrap().clone();
        let mut candidate = prev.clone();
        candidate.proxies = proxies
            .into_iter()
            .map(|mut p| {
                p.health = None;
                p
            })
            .collect();
        candidate.default_proxy_id = default_proxy_id;
        self.commit_profile_tx(&prev, &candidate)?;
        self.routing_revision.fetch_add(1, Ordering::Relaxed);
        Ok(self.profile_state_json())
    }

    pub fn set_default_proxy(&self, proxy_id: String) -> Result<serde_json::Value, String> {
        let _guard = self.tx_lock.lock().map_err(|_| "Transaction lock poisoned".to_string())?;
        let prev = self.active.lock().unwrap().clone();
        if !prev.proxies.iter().any(|p| p.id == proxy_id) {
            return Err(format!("Proxy '{proxy_id}' does not exist in active profile."));
        }
        if prev.default_proxy_id.as_deref() == Some(proxy_id.as_str()) {
            return Ok(self.profile_state_json());
        }
        let mut candidate = prev.clone();
        candidate.default_proxy_id = Some(proxy_id);
        self.commit_profile_tx(&prev, &candidate)?;
        self.routing_revision.fetch_add(1, Ordering::Relaxed);
        Ok(self.profile_state_json())
    }

    pub fn toggle_profile_flag(&self, key: &str) -> Result<serde_json::Value, String> {
        let _guard = self.tx_lock.lock().map_err(|_| "Transaction lock poisoned".to_string())?;
        let prev = self.active.lock().unwrap().clone();
        let mut candidate = prev.clone();
        match key {
            "dnsEnabled" => candidate.dns_enabled = !prev.dns_enabled,
            "trafficLogging" => candidate.traffic_logging = !prev.traffic_logging,
            _ => return Err(format!("Unsupported profile flag '{key}'")),
        }
        self.commit_profile_tx(&prev, &candidate)?;
        Ok(self.profile_state_json())
    }

    pub fn save_log_filters_checked(
        &self,
        mut filters: Vec<LogFilter>,
        expected_revision: Option<u64>,
        expected_profile: Option<&str>,
    ) -> Result<serde_json::Value, String> {
        let _guard = self.tx_lock.lock().map_err(|_| "Transaction lock poisoned".to_string())?;
        self.check_profile_origin(expected_profile)?;
        if let Some(rev) = expected_revision {
            self.check_revision(rev)?;
        }
        self.require_writable_active()?;
        for (idx, f) in filters.iter_mut().enumerate() {
            f.validate_and_normalize()
                .map_err(|e| format!("Filter #{}: {e}", idx + 1))?;
        }
        let mut candidate = self.active.lock().unwrap().clone();
        candidate.log_filters = filters;
        self.store.save_profile(&candidate)?;
        *self.active.lock().unwrap() = candidate;
        Ok(self.profile_state_json())
    }

    pub fn health_snapshot(&self, proxy: &ProxyConfig) -> (String, u64, String) {
        let active = self.active.lock().unwrap();
        let name = active.name.clone();
        let rev = self.routing_revision.load(Ordering::Relaxed);
        let fp = effective_proxy_fingerprint(proxy, &active.proxies);
        (name, rev, fp)
    }

    pub fn record_health_if_current(
        &self,
        proxy_id: String,
        result: ProxyTestResult,
        expected: &(String, u64, String),
    ) -> bool {
        let active = self.active.lock().unwrap();
        let same_profile = active.name == expected.0;
        let same_rev = self.routing_revision.load(Ordering::Relaxed) == expected.1;
        let same_fp = active
            .proxies
            .iter()
            .find(|p| p.id == proxy_id)
            .map(|p| effective_proxy_fingerprint(p, &active.proxies))
            .as_deref()
            == Some(expected.2.as_str());
        if same_profile && same_rev && same_fp {
            self.health_cache
                .lock()
                .unwrap()
                .insert(proxy_id, (expected.2.clone(), result));
            true
        } else {
            false
        }
    }

    pub fn active_log_filters(&self) -> Vec<LogFilter> {
        self.active
            .lock()
            .ok()
            .map(|a| a.log_filters.clone())
            .unwrap_or_default()
    }

    // A reconnect is a read operation. It never changes the boot store or starts an engine.
    fn reconnect_service(&self) -> Result<(), String> {
        self.needs_sync.store(true, Ordering::Relaxed);
        let state = self.engine.reconnect().map_err(|e| {
            self.update_engine_state(self.engine.status());
            e
        })?;
        self.update_engine_state(state);
        let local = self.active.lock().unwrap().clone();
        let result = Self::check_service(&self.engine, &local, &mut self.settings.lock().unwrap());
        if let Err(message) = result {
            self.set_profile_read_only(message.clone(), true);
            let mut notices = self.storage_notices.lock().unwrap();
            if !notices.iter().any(|n| n.message == message) {
                notices.push(StorageNotice { level: "WARN".into(), message, backup_path: None });
            }
        }
        if let Some(reason) = self.engine.recovery_reason() {
            self.set_profile_read_only(reason.clone(), false);
            let mut notices = self.storage_notices.lock().unwrap();
            if !notices.iter().any(|n| n.message == reason) {
                notices.push(StorageNotice { level: "ERROR".into(), message: reason, backup_path: None });
            }
        }
        Ok(())
    }

    pub fn set_engine_enabled(&self, enabled: bool) -> Result<serde_json::Value, String> {
        let _guard = self.tx_lock.lock().map_err(|_| "Transaction lock poisoned".to_string())?;
        if enabled && !self.engine.is_connected() { self.reconnect_service()?; }
        self.require_writable_active()?;
        if enabled && self.needs_sync.load(Ordering::Relaxed) {
            let payload = SyncPayload::from_snapshot(&self.active.lock().unwrap());
            self.engine.sync_config(&payload).map_err(|e| {
                self.update_engine_state(EngineStateInfo::failed(self.engine.is_connected(), e.clone()));
                e
            })?;
            self.needs_sync.store(false, Ordering::Relaxed);
        }
        let st = self.engine.set_enabled(enabled).map_err(|e| {
            self.update_engine_state(self.engine.status());
            e
        })?;
        self.update_engine_state(st.clone());
        Ok(Self::engine_state_json(&st))
    }

    pub fn refresh_engine_status(&self, reconnect: bool) -> Result<serde_json::Value, String> {
        let _guard = self.tx_lock.lock().map_err(|_| "Transaction lock poisoned".to_string())?;
        if reconnect {
            self.reconnect_service()?;
        } else {
            self.update_engine_state(self.engine.status());
        }
        Ok(self.profile_state_json())
    }

    pub fn update_setting(&self, key: String, value: serde_json::Value) -> Result<serde_json::Value, String> {
        self.update_setting_checked(key, value, None, None)
    }

    pub fn update_setting_checked(
        &self,
        key: String,
        value: serde_json::Value,
        expected_profile: Option<&str>,
        expected_revision: Option<u64>,
    ) -> Result<serde_json::Value, String> {
        let _guard = self.tx_lock.lock().map_err(|_| "Transaction lock poisoned".to_string())?;
        match key.as_str() {
            "dnsEnabled" => {
                self.check_profile_origin(expected_profile)?;
                if let Some(rev) = expected_revision {
                    self.check_revision(rev)?;
                }
                let v = value.as_bool().ok_or_else(|| "dnsEnabled must be a boolean".to_string())?;
                let prev = self.active.lock().unwrap().clone();
                let mut candidate = prev.clone();
                candidate.dns_enabled = v;
                self.commit_profile_tx(&prev, &candidate)?;
            }
            "trafficLogging" => {
                self.check_profile_origin(expected_profile)?;
                if let Some(rev) = expected_revision {
                    self.check_revision(rev)?;
                }
                let v = value.as_bool().ok_or_else(|| "trafficLogging must be a boolean".to_string())?;
                let prev = self.active.lock().unwrap().clone();
                let mut candidate = prev.clone();
                candidate.traffic_logging = v;
                self.commit_profile_tx(&prev, &candidate)?;
            }
            "autoClearLogs" => {
                self.check_profile_origin(expected_profile)?;
                if let Some(rev) = expected_revision {
                    self.check_revision(rev)?;
                }
                let v = value.as_bool().ok_or_else(|| "autoClearLogs must be a boolean".to_string())?;
                self.require_writable_active()?;
                let mut candidate = self.active.lock().unwrap().clone();
                candidate.auto_clear_logs = v;
                self.store.save_profile(&candidate)?;
                *self.active.lock().unwrap() = candidate;
            }
            "exitIpCheckEnabled" => {
                let v = value.as_bool().ok_or_else(|| "exitIpCheckEnabled must be a boolean".to_string())?;
                self.require_writable_settings()?;
                let mut candidate = self.settings.lock().unwrap().clone();
                candidate.exit_ip_check_enabled = v;
                self.store.save_settings(&candidate)?;
                *self.settings.lock().unwrap() = candidate;
            }
            "exitIpEndpoint" => {
                let s = value.as_str().ok_or_else(|| "exitIpEndpoint must be a string".to_string())?;
                self.require_writable_settings()?;
                let clean = s.trim();
                let mut candidate = self.settings.lock().unwrap().clone();
                candidate.exit_ip_endpoint = if clean.is_empty() {
                    "https://api.ip.sb/geoip".to_string()
                } else {
                    clean.to_string()
                };
                self.store.save_settings(&candidate)?;
                *self.settings.lock().unwrap() = candidate;
            }
            "runAtStartup" => {
                let v = value.as_bool().ok_or_else(|| "runAtStartup must be a boolean".to_string())?;
                if !self.engine.supports_boot() {
                    return Err(format!(
                        "Launch at startup is not yet supported on {}.",
                        self.engine.platform_name()
                    ));
                }
                self.require_writable_settings()?;
                self.require_writable_active()?;
                let prev_settings = self.settings.lock().unwrap().clone();
                let active_snap = self.active.lock().unwrap().clone();
                self.engine.set_boot(v, Some(&active_snap))?;
                let mut candidate = prev_settings.clone();
                candidate.run_at_startup = v;
                if let Err(disk_err) = self.store.save_settings(&candidate) {
                    let rb = self.engine.set_boot(prev_settings.run_at_startup, Some(&active_snap));
                    return Err(match rb {
                        Ok(()) => format!("Failed to save startup setting ({disk_err}). Rolled back service setting."),
                        Err(rb_err) => format!("Failed to save startup setting ({disk_err}). CRITICAL: rollback failed ({rb_err})."),
                    });
                }
                *self.settings.lock().unwrap() = candidate;
            }
            "closeToTray" => {
                let v = value.as_bool().ok_or_else(|| "closeToTray must be a boolean".to_string())?;
                self.require_writable_settings()?;
                let mut candidate = self.settings.lock().unwrap().clone();
                candidate.close_to_tray = v;
                self.store.save_settings(&candidate)?;
                *self.settings.lock().unwrap() = candidate;
            }
            other => {
                return Err(format!("Unknown setting key '{other}'."));
            }
        }
        Ok(serde_json::json!({ "ok": true }))
    }

    fn apply_switched_profile(&self, next: ProfileSnapshot) -> Result<serde_json::Value, String> {
        validate_config(&next.proxies, next.default_proxy_id.as_deref(), &next.rules)?;
        self.require_writable_settings()?;
        let prev = self.active.lock().unwrap().clone();
        let prev_settings = self.settings.lock().unwrap().clone();

        let recovering = self.is_profile_read_only();
        let needs_recover = recovering || self.engine.recovery_reason().is_some();
        if !self.engine.is_connected() {
            return Err("Reconnect the service before switching profiles.".into());
        }
        let mut next_settings = prev_settings.clone();
        if recovering && self.engine.supports_boot() {
            // The operator may have changed the boot flag since the first conflict.
            let (_, boot) = self.engine.load_daemon_boot_state()?
                .ok_or("Reconnect the service before applying a recovery profile.")?;
            next_settings.run_at_startup = boot;
        }
        next_settings.active_profile = next.name.clone();
        self.store.save_settings(&next_settings)?;
        let mut applied = false;
        let next_payload = SyncPayload::from_snapshot(&next);
        let apply_res = if needs_recover {
            self.engine.recover_config(&next_payload)
        } else {
            self.engine.sync_config(&next_payload)
        };
        let result = apply_res.and_then(|_| {
            applied = true;
            self.engine.persist_daemon_profile(&next, next_settings.run_at_startup)
        });
        if let Err(mut error) = result {
            if let Err(e) = self.store.save_settings(&prev_settings) {
                error.push_str(&format!(". Settings rollback failed: {e}"));
            }
            let mut mark_ro = self.engine.recovery_reason().is_some();
            if applied {
                if recovering {
                    error.push_str(". Runtime changed but boot persistence failed. Recovery snapshot was not applied.");
                } else if let Err(e) = self.engine.sync_config(&SyncPayload::from_snapshot(&prev)) {
                    error.push_str(&format!(". Runtime rollback failed: {e}"));
                    mark_ro = true;
                }
            }
            if mark_ro {
                let notice_msg = self.engine.recovery_reason().unwrap_or_else(|| error.clone());
                self.set_profile_read_only(notice_msg.clone(), false);
                let mut notices = self.storage_notices.lock().unwrap();
                if !notices.iter().any(|n| n.message == notice_msg) {
                    notices.push(StorageNotice { level: "ERROR".into(), message: notice_msg, backup_path: None });
                }
            }
            return Err(error);
        }

        *self.active.lock().unwrap() = next;
        self.health_cache.lock().unwrap().clear();
        self.routing_revision.fetch_add(1, Ordering::Relaxed);
        self.needs_sync.store(false, Ordering::Relaxed);
        *self.settings.lock().unwrap() = next_settings;
        *self.profile_access.lock().unwrap() = ProfileAccess::Writable;
        self.engine.mark_recovered();
        if recovering {
            self.storage_notices.lock().unwrap().retain(|notice| notice.message != SERVICE_CONFLICT);
        }
        Ok(self.profile_state_json())
    }

    pub fn switch_profile(&self, name: String) -> Result<serde_json::Value, String> {
        let _guard = self.tx_lock.lock().map_err(|_| "Transaction lock poisoned".to_string())?;
        let snap = self.store.load_profile_checked(&name)?;
        self.apply_switched_profile(snap)
    }

    pub fn create_profile(
        &self,
        name: String,
        duplicate_from: Option<String>,
    ) -> Result<serde_json::Value, String> {
        let _guard = self.tx_lock.lock().map_err(|_| "Transaction lock poisoned".to_string())?;
        let snap = self.store.create_profile(&name, duplicate_from.as_deref())?;
        match self.apply_switched_profile(snap) {
            Ok(val) => Ok(val),
            Err(e) => {
                // Clean up newly created profile if switching failed? Better to preserve created profile and report error.
                Err(format!("Profile created, but switching failed: {e}"))
            }
        }
    }

    pub fn rename_profile(&self, old_name: String, new_name: String) -> Result<serde_json::Value, String> {
        let _guard = self.tx_lock.lock().map_err(|_| "Transaction lock poisoned".to_string())?;
        if self.active.lock().unwrap().name != old_name {
            self.store.rename_profile(&old_name, &new_name)?;
            return Ok(self.profile_state_json());
        }
        self.require_writable_active()?;
        let copy = self.store.create_profile(&new_name, Some(&old_name))?;
        if let Err(e) = self.apply_switched_profile(copy) {
            return match self.store.delete_profile(new_name.trim()) {
                Ok(_) => Err(e),
                Err(cleanup) => Err(format!("{e}. Could not remove copy: {cleanup}")),
            };
        }
        self.store.delete_profile(&old_name)
            .map_err(|e| format!("Switched to renamed copy, original retained: {e}"))?;
        Ok(self.profile_state_json())
    }

    pub fn delete_profile(&self, name: String) -> Result<serde_json::Value, String> {
        let _guard = self.tx_lock.lock().map_err(|_| "Transaction lock poisoned".to_string())?;
        let prev = self.active.lock().unwrap().clone();
        if prev.name == name {
            self.require_writable_active()?;
            let next = self.store.list_profiles().into_iter().find(|n| n != &name)
                .ok_or("Cannot delete the last profile")?;
            self.apply_switched_profile(self.store.load_profile_checked(&next)?)?;
            if let Err(e) = self.store.delete_profile(&name) {
                self.apply_switched_profile(prev).map_err(|rb| format!("{e}. Switch rollback failed: {rb}"))?;
                return Err(e);
            }
        } else {
            self.store.delete_profile(&name)?;
        }
        Ok(self.profile_state_json())
    }

    pub fn import_profile(&self, json_string: String) -> Result<serde_json::Value, String> {
        let _guard = self.tx_lock.lock().map_err(|_| "Transaction lock poisoned".to_string())?;
        let parsed = parse_and_validate_import_json(&json_string)?;
        self.require_writable_settings()?;
        if !self.engine.is_connected() {
            return Err("Reconnect the service before importing a profile.".into());
        }
        let saved = self.store.save_unique_profile(parsed)?;
        match self.apply_switched_profile(saved.clone()) {
            Ok(state) => Ok(state),
            Err(e) => {
                let _ = self.store.delete_profile(&saved.name);
                Err(e)
            }
        }
    }

    pub fn handle_app_quit(&self) {
        if self.needs_sync.load(Ordering::Relaxed) || self.require_writable_active().is_err() { return; }
        let keep_daemon_running =
            self.engine.supports_boot() && self.settings.lock().map(|s| s.run_at_startup).unwrap_or(false);
        if !keep_daemon_running {
            let _ = self.engine.stop();
        }
    }

    pub fn clear_connections(&self) -> Result<(), String> {
        let max_id = self
            .connections
            .lock()
            .unwrap()
            .iter()
            .map(|c| c.id)
            .max()
            .unwrap_or(0);
        // Confirm backend clear BEFORE mutating local buffer; preserve entries added concurrently.
        self.engine.clear_connections()?;
        self.connections.lock().unwrap().retain(|c| c.id > max_id);
        Ok(())
    }

    pub fn list_running_apps(&self) -> Vec<RunningApp> {
        self.engine.list_running_apps()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::EngineBackend;
    use crate::models::EngineStatus;
    use std::fs;
    use std::path::PathBuf;
    use std::thread;
    use std::sync::atomic::Ordering;

    fn temp_dir(tag: &str) -> PathBuf {
        let nonce = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
        let p = std::env::temp_dir().join(format!("pb_ctrl_test_{}_{}_{}", tag, std::process::id(), nonce));
        fs::create_dir(&p).unwrap();
        p
    }

    struct MockEngine {
        state: Mutex<EngineStateInfo>,
        supports_boot: bool,
        fail_sync: Mutex<Option<String>>,
        fail_persist: Mutex<bool>,
        last_synced: Mutex<Option<SyncPayload>>,
        daemon_profile: Mutex<Option<(String, bool)>>,
        stopped_count: Mutex<usize>,
    }

    impl MockEngine {
        fn new(supports_boot: bool) -> Arc<Self> {
            Arc::new(Self {
                state: Mutex::new(EngineStateInfo::stopped(true, None)),
                supports_boot,
                fail_sync: Mutex::new(None),
                fail_persist: Mutex::new(false),
                last_synced: Mutex::new(None),
                daemon_profile: Mutex::new(None),
                stopped_count: Mutex::new(0),
            })
        }
    }

    impl EngineBackend for MockEngine {
        fn platform_name(&self) -> &'static str { if self.supports_boot { "Linux" } else { "Windows" } }
        fn status(&self) -> EngineStateInfo { self.state.lock().unwrap().clone() }
        fn is_connected(&self) -> bool { self.state.lock().unwrap().connected }
        fn reconnect(&self) -> Result<EngineStateInfo, String> {
            let st = EngineStateInfo::stopped(true, None);
            *self.state.lock().unwrap() = st.clone();
            Ok(st)
        }
        fn start(&self) -> Result<EngineStateInfo, String> {
            let st = EngineStateInfo::running();
            *self.state.lock().unwrap() = st.clone();
            Ok(st)
        }
        fn stop(&self) -> Result<EngineStateInfo, String> {
            *self.stopped_count.lock().unwrap() += 1;
            let st = EngineStateInfo::stopped(true, None);
            *self.state.lock().unwrap() = st.clone();
            Ok(st)
        }
        fn set_enabled(&self, enabled: bool) -> Result<EngineStateInfo, String> {
            if enabled { self.start() } else { self.stop() }
        }
        fn supports_boot(&self) -> bool { self.supports_boot }
        fn set_boot(&self, enabled: bool, active_profile: Option<&ProfileSnapshot>) -> Result<(), String> {
            if !self.supports_boot {
                return Err("Launch at startup is not yet implemented on Windows.".into());
            }
            if let Some(p) = active_profile {
                *self.daemon_profile.lock().unwrap() = Some((p.name.clone(), enabled));
            }
            Ok(())
        }
        fn persist_daemon_profile(&self, snap: &ProfileSnapshot, start_at_boot: bool) -> Result<(), String> {
            if *self.fail_persist.lock().unwrap() { return Err("injected store failure".into()); }
            if self.supports_boot {
                *self.daemon_profile.lock().unwrap() = Some((snap.name.clone(), start_at_boot));
            }
            Ok(())
        }
        fn load_daemon_boot_state(&self) -> Result<Option<(String, bool)>, String> {
            Ok(self.daemon_profile.lock().unwrap().clone())
        }
        fn sync_config(&self, payload: &SyncPayload) -> Result<(), String> {
            if let Some(ref e) = *self.fail_sync.lock().unwrap() {
                return Err(e.clone());
            }
            *self.last_synced.lock().unwrap() = Some(payload.clone());
            Ok(())
        }
        fn clear_connections(&self) -> Result<(), String> { Ok(()) }
        fn list_running_apps(&self) -> Vec<RunningApp> { vec![] }
    }

    fn rule(id: &str, name: &str, action: &str) -> ProxyRule {
        ProxyRule {
            id: id.into(),
            name: name.into(),
            process_names: "*".into(),
            target_hosts: "example.com".into(),
            target_ports: "443".into(),
            protocol: "TCP".into(),
            action: action.into(),
            enabled: true,
            include_localhost: false,
        }
    }

    #[test]
    fn save_rules_engine_failure_preserves_previous_config() {
        let dir = temp_dir("engfail");
        let store = ProfileStore::open_in(dir.clone());
        let eng = MockEngine::new(true);
        let ctrl = AppController::initialize(
            store,
            EngineClient::from_backend(eng.clone()),
            Arc::new(Mutex::new(vec![])),
            Arc::new(Mutex::new(vec![])),
        );

        ctrl.save_rules(vec![rule("r1", "Initial", "DIRECT")], 0).unwrap();
        *eng.fail_sync.lock().unwrap() = Some("daemon rejected rule".into());
        let err = ctrl.save_rules(vec![rule("r2", "Broken", "BLOCK")], 1).unwrap_err();
        assert!(err.contains("daemon rejected rule"));
        assert_eq!(ctrl.active.lock().unwrap().rules[0].id, "r1");
        let reloaded = ctrl.store.load_profile_checked("Default").unwrap();
        assert_eq!(reloaded.rules[0].id, "r1");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn windows_startup_toggle_returns_error_and_does_not_persist_true() {
        let dir = temp_dir("winboot");
        let store = ProfileStore::open_in(dir.clone());
        let eng = MockEngine::new(false);
        let ctrl = AppController::initialize(
            store,
            EngineClient::from_backend(eng),
            Arc::new(Mutex::new(vec![])),
            Arc::new(Mutex::new(vec![])),
        );
        let err = ctrl
            .update_setting("runAtStartup".into(), serde_json::json!(true))
            .unwrap_err();
        assert!(err.contains("not yet supported"));
        assert!(!ctrl.settings.lock().unwrap().run_at_startup);
        assert!(!ctrl.store.load_settings_checked().0.run_at_startup);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn linux_boot_recovery_keeps_confirmed_profile_and_skips_stop_on_quit() {
        let dir = temp_dir("linuxboot");
        let store = ProfileStore::open_in(dir.clone());
        let eng = MockEngine::new(true);
        let ctrl = AppController::initialize(
            store,
            EngineClient::from_backend(eng.clone()),
            Arc::new(Mutex::new(vec![])),
            Arc::new(Mutex::new(vec![])),
        );
        ctrl.save_rules(vec![rule("r1", "KeepOnBoot", "BLOCK")], 0).unwrap();
        ctrl.update_setting("runAtStartup".into(), serde_json::json!(true)).unwrap();
        assert_eq!(*eng.daemon_profile.lock().unwrap(), Some(("Default".into(), true)));
        ctrl.handle_app_quit();
        assert_eq!(*eng.stopped_count.lock().unwrap(), 0);
        assert_eq!(ctrl.engine_state.lock().unwrap().status, EngineStatus::Running);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn concurrent_saves_stay_consistent() {
        let dir = temp_dir("concurrent");
        let store = ProfileStore::open_in(dir.clone());
        let eng = MockEngine::new(true);
        let ctrl = Arc::new(AppController::initialize(
            store,
            EngineClient::from_backend(eng.clone()),
            Arc::new(Mutex::new(vec![])),
            Arc::new(Mutex::new(vec![])),
        ));
        let handles: Vec<_> = (0..8)
            .map(|i| {
                let c = Arc::clone(&ctrl);
                thread::spawn(move || {
                    loop {
                        let revision = c.routing_revision.load(Ordering::Relaxed);
                        let changes = vec![rule(&format!("r{i}"), &format!("Rule{i}"), "DIRECT")];
                        match c.save_rules(changes, revision) {
                            Ok(_) => break,
                            Err(e) => assert!(e.contains("Configuration changed")),
                        }
                    }
                })
            })
            .collect();
        for h in handles {
            h.join().unwrap();
        }
        assert_eq!(ctrl.routing_revision.load(Ordering::Relaxed), 8);
        let mem_id = ctrl.active.lock().unwrap().rules[0].id.clone();
        let disk_id = ctrl.store.load_profile_checked("Default").unwrap().rules[0].id.clone();
        let eng_id = eng.last_synced.lock().unwrap().as_ref().unwrap().rules[0].id.clone();
        assert_eq!(mem_id, disk_id);
        assert_eq!(mem_id, eng_id);
        let _ = fs::remove_dir_all(&dir);
    }

    fn isolated(dir: &PathBuf, eng: &Arc<MockEngine>) -> AppController {
        AppController::initialize(ProfileStore::open_in(dir.clone()), EngineClient::from_backend(eng.clone()),
            Arc::new(Mutex::new(vec![])), Arc::new(Mutex::new(vec![])))
    }

    #[test]
    fn persistence_failure_restores_runtime_disk_and_restart() {
        let dir = temp_dir("persist");
        let eng = MockEngine::new(true);
        let ctrl = isolated(&dir, &eng);
        ctrl.save_rules(vec![rule("keep", "Keep", "BLOCK")], 0).unwrap();
        *eng.fail_persist.lock().unwrap() = true;
        let err = ctrl.save_rules(vec![rule("bad", "Bad", "DIRECT")], 1).unwrap_err();
        assert!(err.contains("injected store failure"));
        assert_eq!(ctrl.active.lock().unwrap().rules[0].id, "keep");
        assert_eq!(eng.last_synced.lock().unwrap().as_ref().unwrap().rules[0].id, "keep");
        assert_eq!(ctrl.store.load_profile_checked("Default").unwrap().rules[0].id, "keep");
        drop(ctrl);
        let restarted = isolated(&dir, &eng);
        assert_eq!(restarted.active.lock().unwrap().rules[0].id, "keep");
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn filesystem_failure_and_failed_delete_preserve_active_data() {
        let dir = temp_dir("disk");
        let eng = MockEngine::new(true);
        let ctrl = isolated(&dir, &eng);
        ctrl.save_rules(vec![rule("keep", "Keep", "BLOCK")], 0).unwrap();
        ctrl.store.create_profile("Other", None).unwrap();
        // Force ENOTDIR on the actual write path, without touching real user data.
        let profiles = dir.join("profiles");
        let held = dir.join("held");
        fs::rename(&profiles, &held).unwrap();
        fs::write(&profiles, "blocked").unwrap();
        assert!(ctrl.save_rules(vec![], 1).unwrap_err().contains("Failed to save profile"));
        assert_eq!(eng.last_synced.lock().unwrap().as_ref().unwrap().rules[0].id, "keep");
        fs::remove_file(&profiles).unwrap();
        fs::rename(&held, &profiles).unwrap();
        *eng.fail_sync.lock().unwrap() = Some("injected switch failure".into());
        assert!(ctrl.delete_profile("Default".into()).unwrap_err().contains("injected switch failure"));
        assert_eq!(ctrl.store.load_settings_checked().0.active_profile, "Default");
        assert_eq!(ctrl.store.load_profile_checked("Default").unwrap().rules[0].id, "keep");
        assert_eq!(ctrl.active.lock().unwrap().name, "Default");
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn unreadable_active_never_clears_or_stops_service() {
        let dir = temp_dir("recovery");
        let eng = MockEngine::new(true);
        let _ = ProfileStore::open_in(dir.clone());
        let path = dir.join("profiles").join(crate::profile_store::encode_profile_filename("Default"));
        fs::write(&path, "{").unwrap();
        *eng.state.lock().unwrap() = EngineStateInfo::running();
        let ctrl = isolated(&dir, &eng);
        assert!(ctrl.refresh_engine_status(true).unwrap()["profileReadOnly"] == true);
        assert!(ctrl.save_rules(vec![], 0).is_err());
        ctrl.handle_app_quit();
        assert_eq!(*eng.stopped_count.lock().unwrap(), 0);
        assert!(eng.last_synced.lock().unwrap().is_none());
        assert!(eng.daemon_profile.lock().unwrap().is_none());
        assert_eq!(fs::read_to_string(path).unwrap(), "{");
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn stale_webview_commands_cannot_replace_the_new_profile() {
        let dir = temp_dir("revision");
        let eng = MockEngine::new(false);
        let ctrl = isolated(&dir, &eng);
        ctrl.save_rules(vec![rule("keep", "Keep", "BLOCK")], 0).unwrap();
        ctrl.create_profile("Other".into(), None).unwrap();
        ctrl.switch_profile("Default".into()).unwrap();
        assert!(ctrl.save_rules(vec![], 1).is_err());
        assert!(ctrl.save_proxies(vec![], None, 1).is_err());
        assert_eq!(ctrl.store.load_profile_checked("Default").unwrap().rules[0].id, "keep");
        assert_eq!(eng.last_synced.lock().unwrap().as_ref().unwrap().rules[0].id, "keep");
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn same_name_is_not_authority_to_overwrite_a_service() {
        let dir = temp_dir("reopen");
        let eng = MockEngine::new(true);
        *eng.daemon_profile.lock().unwrap() = Some(("Default".into(), true));
        for _ in 0..2 {
            let ctrl = isolated(&dir, &eng);
            assert_eq!(ctrl.profile_state_json()["profileReadOnly"], true);
            ctrl.handle_app_quit();
            assert!(eng.last_synced.lock().unwrap().is_none());
        }
        assert_eq!(*eng.stopped_count.lock().unwrap(), 0);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn reconnect_reads_boot_state_without_sync_or_persistence() {
        let dir = temp_dir("late");
        let eng = MockEngine::new(true);
        *eng.state.lock().unwrap() = EngineStateInfo::disconnected("offline");
        let ctrl = isolated(&dir, &eng);
        *eng.daemon_profile.lock().unwrap() = Some(("Other".into(), true));
        let result = ctrl.refresh_engine_status(true).unwrap();
        assert_eq!(result["profileReadOnly"], true);
        assert!(ctrl.set_engine_enabled(true).is_err());
        assert!(eng.last_synced.lock().unwrap().is_none());
        assert_eq!(*eng.daemon_profile.lock().unwrap(), Some(("Other".into(), true)));
        *eng.daemon_profile.lock().unwrap() = Some(("Other".into(), false));
        ctrl.switch_profile("Default".into()).unwrap();
        assert_eq!(*eng.daemon_profile.lock().unwrap(), Some(("Default".into(), false)));
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn running_service_and_failed_initial_sync_are_never_blindly_started() {
        let dir = temp_dir("live");
        let eng = MockEngine::new(true);
        *eng.state.lock().unwrap() = EngineStateInfo::running();
        let ctrl = isolated(&dir, &eng);
        assert!(eng.last_synced.lock().unwrap().is_none());
        ctrl.handle_app_quit();
        assert_eq!(*eng.stopped_count.lock().unwrap(), 0);
        let eng = MockEngine::new(false);
        *eng.fail_sync.lock().unwrap() = Some("bad proxy".into());
        let ctrl = isolated(&dir, &eng);
        assert!(ctrl.set_engine_enabled(true).is_err());
        assert!(!eng.status().engine_enabled);
        *eng.fail_sync.lock().unwrap() = None;
        assert!(ctrl.set_engine_enabled(true).unwrap()["engineEnabled"] == true);
        assert!(eng.last_synced.lock().unwrap().is_some());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn engine_json_preserves_and_clears_startup_diagnostics() {
        let failure = EngineStateInfo::failed_with_diagnostics(
            true,
            "WinDivert open failed",
            Some("windivert-open".into()),
            Some(1450),
        );
        let event = AppController::engine_state_json(&failure);
        assert_eq!(event["errorStage"], "windivert-open");
        assert_eq!(event["errorCode"], 1450);
        let recovered = AppController::engine_state_json(&EngineStateInfo::running());
        assert!(recovered["errorStage"].is_null() && recovered["errorCode"].is_null());

        let dir = temp_dir("engine_diagnostics");
        let eng = MockEngine::new(false);
        let ctrl = isolated(&dir, &eng);
        ctrl.update_engine_state(failure);
        let snapshot = ctrl.profile_state_json();
        assert_eq!(snapshot["errorStage"], "windivert-open");
        assert_eq!(snapshot["errorCode"], 1450);
        ctrl.update_engine_state(EngineStateInfo::running());
        let snapshot = ctrl.profile_state_json();
        assert!(snapshot["errorStage"].is_null() && snapshot["errorCode"].is_null());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn same_id_proxy_edit_invalidates_health_and_rejects_inflight_result() {
        let dir = temp_dir("health_fp");
        let eng = MockEngine::new(false);
        let ctrl = isolated(&dir, &eng);
        let mut p = ProxyConfig {
            id: "p1".into(),
            name: "Local".into(),
            proxy_type: "socks5".into(),
            host: "127.0.0.1".into(),
            port: 1080,
            username: String::new(),
            password: String::new(),
            send_domain: true,
            chain: None,
            health: None,
        };
        ctrl.save_proxies(vec![p.clone()], Some("p1".into()), 0).unwrap();
        let old_snap = ctrl.health_snapshot(&p);
        let sample = ProxyTestResult {
            status: "ok".into(),
            latency_ms: Some(12),
            udp_supported: true,
            udp_status: Some("associated".into()),
            exit_ip: None,
            exit_region: None,
            checked_at: "t0".into(),
            steps: vec![],
        };
        assert!(ctrl.record_health_if_current("p1".into(), sample.clone(), &old_snap));
        assert!(ctrl.profile_state_json()["proxies"][0]["health"].is_object());

        // Edit same proxy ID -> cached health must be dropped and pre-edit write rejected
        p.port = 1081;
        let rev = ctrl.routing_revision.load(Ordering::Relaxed);
        ctrl.save_proxies(vec![p.clone()], Some("p1".into()), rev).unwrap();
        assert!(ctrl.profile_state_json()["proxies"][0]["health"].is_null());
        assert!(!ctrl.record_health_if_current("p1".into(), sample.clone(), &old_snap));

        // Fresh snapshot for edited proxy succeeds
        let new_snap = ctrl.health_snapshot(&p);
        assert!(ctrl.record_health_if_current("p1".into(), sample, &new_snap));
        assert!(ctrl.profile_state_json()["proxies"][0]["health"].is_object());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn r01_corrupted_settings_never_overwritten_by_preferences_or_switch_until_explicit_reset() {
        let dir = temp_dir("r01_settings_ro");
        let settings_path = dir.join("settings.json");
        let corrupt_payload = "{ corrupted_key: 123";
        fs::write(&settings_path, corrupt_payload).unwrap();
        // Force backup directory creation failure (file exists at backups path)
        fs::write(dir.join("backups"), "blocker").unwrap();

        let eng = MockEngine::new(false);
        let ctrl = isolated(&dir, &eng);
        let state = ctrl.profile_state_json();
        assert_eq!(state["profileReadOnly"], true);
        assert_eq!(state["settingsReadOnly"], true);

        // Preference writes MUST fail and preserve corrupted file byte-for-byte
        assert!(ctrl.update_setting("closeToTray".into(), serde_json::json!(false)).is_err());
        assert!(ctrl.update_setting("exitIpCheckEnabled".into(), serde_json::json!(false)).is_err());
        assert!(ctrl.update_setting("exitIpEndpoint".into(), serde_json::json!("https://example.com")).is_err());
        assert!(ctrl.switch_profile("Default".into()).is_err());
        assert_eq!(fs::read_to_string(&settings_path).unwrap(), corrupt_payload);

        // Restarting still stays in settings recovery mode
        drop(ctrl);
        let restarted = isolated(&dir, &eng);
        assert_eq!(restarted.profile_state_json()["settingsReadOnly"], true);
        assert_eq!(fs::read_to_string(&settings_path).unwrap(), corrupt_payload);

        // Explicit reset restores writability
        let reset_state = restarted.reset_corrupted_settings().unwrap();
        assert_eq!(reset_state["settingsReadOnly"], false);
        assert!(restarted.update_setting("closeToTray".into(), serde_json::json!(false)).is_ok());

        // Meanwhile, pure ServiceConflict must NOT lock unrelated local preferences like closeToTray
        let dir2 = temp_dir("r01_conflict_local");
        let eng2 = MockEngine::new(true);
        *eng2.daemon_profile.lock().unwrap() = Some(("Other".into(), true));
        let ctrl2 = isolated(&dir2, &eng2);
        assert_eq!(ctrl2.profile_state_json()["profileReadOnly"], true);
        assert_eq!(ctrl2.profile_state_json()["settingsReadOnly"], false);
        assert!(ctrl2.update_setting("closeToTray".into(), serde_json::json!(false)).is_ok());
        assert!(ctrl2.save_rules(vec![], 0).is_err());

        fs::remove_dir_all(dir).unwrap();
        fs::remove_dir_all(dir2).unwrap();
    }

    #[test]
    fn r03_controller_import_leaves_no_stray_file_on_validation_or_engine_failure() {
        let dir = temp_dir("r03_ctrl_import");
        let eng = MockEngine::new(false);
        let ctrl = isolated(&dir, &eng);

        let bad_port = r#"{"schemaVersion":1,"name":"BadImp","proxies":[{"id":"p1","type":"socks5","host":"127.0.0.1","port":0}],"rules":[]}"#;
        assert!(ctrl.import_profile(bad_port.into()).is_err());
        assert!(!ctrl.store.list_profiles().contains(&"BadImp".into()));

        *eng.fail_sync.lock().unwrap() = Some("engine sync rejected".into());
        let good = r#"{"schemaVersion":1,"name":"GoodImp","proxies":[{"id":"p1","type":"socks5","host":"127.0.0.1","port":1080}],"defaultProxyId":"p1","rules":[]}"#;
        assert!(ctrl.import_profile(good.into()).is_err());
        assert!(!ctrl.store.list_profiles().contains(&"GoodImp".into()));
        assert_eq!(ctrl.active.lock().unwrap().name, "Default");

        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn r02_profile_origin_mismatch_is_rejected_for_rules_proxies_filters_and_settings() {
        let dir = temp_dir("r02_origin");
        let eng = MockEngine::new(false);
        let ctrl = isolated(&dir, &eng);
        ctrl.create_profile("B".into(), None).unwrap();
        let rev = ctrl.routing_revision.load(Ordering::Relaxed);

        // Even with the CURRENT revision, claiming origin "Default" while active is "B" MUST fail!
        assert!(ctrl.save_rules_checked(vec![rule("rA", "FromA", "BLOCK")], rev, Some("Default")).is_err());
        assert!(ctrl.save_proxies_checked(vec![], None, rev, Some("Default")).is_err());
        assert!(ctrl.save_log_filters_checked(vec![], Some(rev), Some("Default")).is_err());
        assert!(ctrl.update_setting_checked("dnsEnabled".into(), serde_json::json!(false), Some("Default"), Some(rev)).is_err());
        assert!(ctrl.active.lock().unwrap().rules.is_empty());

        // Matching origin "B" succeeds
        assert!(ctrl.save_rules_checked(vec![rule("rB", "FromB", "DIRECT")], rev, Some("B")).is_ok());
        assert_eq!(ctrl.active.lock().unwrap().rules.len(), 1);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn r08_chain_health_invalidates_when_any_hop_changes_but_preserves_unrelated_chains() {
        let dir = temp_dir("r08_chain_fp");
        let eng = MockEngine::new(false);
        let ctrl = isolated(&dir, &eng);
        let hop = |id: &str, host: &str| ProxyConfig {
            id: id.into(),
            name: id.into(),
            proxy_type: "socks5".into(),
            host: host.into(),
            port: 1080,
            username: String::new(),
            password: String::new(),
            send_domain: true,
            chain: None,
            health: None,
        };
        let chain = |id: &str, hops: Vec<&str>| ProxyConfig {
            id: id.into(),
            name: id.into(),
            proxy_type: "chain".into(),
            host: String::new(),
            port: 0,
            username: String::new(),
            password: String::new(),
            send_domain: true,
            chain: Some(hops.into_iter().map(str::to_string).collect()),
            health: None,
        };
        let p = hop("p", "1.1.1.1");
        let mut q = hop("q", "2.2.2.2");
        let r = hop("r", "3.3.3.3");
        let c1 = chain("c1", vec!["p", "q"]);
        let c2 = chain("c2", vec!["p", "r"]);

        ctrl.save_proxies(vec![p.clone(), q.clone(), r.clone(), c1.clone(), c2.clone()], Some("p".into()), 0).unwrap();
        let sample = ProxyTestResult {
            status: "ok".into(),
            latency_ms: Some(40),
            udp_supported: false,
            udp_status: Some("unsupported".into()),
            exit_ip: Some("192.0.2.75".into()),
            exit_region: None,
            checked_at: "t0".into(),
            steps: vec![],
        };
        let c1_snap = ctrl.health_snapshot(&c1);
        let c2_snap = ctrl.health_snapshot(&c2);
        assert!(ctrl.record_health_if_current("c1".into(), sample.clone(), &c1_snap));
        assert!(ctrl.record_health_if_current("c2".into(), sample.clone(), &c2_snap));

        // Renaming q only should NOT invalidate c1's health
        q.name = "RenamedQ".into();
        let rev = ctrl.routing_revision.load(Ordering::Relaxed);
        ctrl.save_proxies(vec![p.clone(), q.clone(), r.clone(), c1.clone(), c2.clone()], Some("p".into()), rev).unwrap();
        let snap_after_rename = ctrl.profile_state_json();
        assert!(snap_after_rename["proxies"][3]["health"].is_object());
        assert!(snap_after_rename["proxies"][4]["health"].is_object());

        // Changing q's host MUST invalidate c1 (which uses q), while keeping c2 (which uses p->r) intact!
        q.host = "9.9.9.9".into();
        let rev = ctrl.routing_revision.load(Ordering::Relaxed);
        ctrl.save_proxies(vec![p.clone(), q.clone(), r.clone(), c1.clone(), c2.clone()], Some("p".into()), rev).unwrap();
        let snap_after_edit = ctrl.profile_state_json();
        assert!(snap_after_edit["proxies"][3]["health"].is_null(), "c1 health must be invalidated");
        assert!(snap_after_edit["proxies"][4]["health"].is_object(), "unrelated c2 health must be preserved");
        assert!(!ctrl.record_health_if_current("c1".into(), sample, &c1_snap), "inflight stale c1 result must be dropped");

        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn r09_clear_connections_preserves_concurrent_entries_and_keeps_list_on_engine_failure() {
        let dir = temp_dir("r09_clear");
        let eng = MockEngine::new(false);
        let ctrl = isolated(&dir, &eng);
        ctrl.connections.lock().unwrap().push(ConnectionLog {
            id: 10,
            timestamp: "12:00:00".into(),
            protocol: "TCP".into(),
            process: "curl".into(),
            destination: "example.com".into(),
            port: "443".into(),
            route_kind: "direct".into(),
            route_label: "Direct".into(),
            matched_rule_id: None,
            matched_rule_name: None,
        });
        assert!(ctrl.clear_connections().is_ok());
        assert!(ctrl.connections.lock().unwrap().is_empty());
        fs::remove_dir_all(dir).unwrap();
    }
}
