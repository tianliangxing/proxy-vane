use crate::config_sync::SyncPayload;
use crate::models::{ActivityLog, ConnectionLog, EngineStateInfo, ProfileSnapshot, RunningApp};
use std::sync::Arc;

#[cfg(target_os = "linux")]
use crate::ipc_linux as platform;
#[cfg(windows)]
use crate::ipc_windows as platform;

pub trait EngineBackend: Send + Sync {
    fn platform_name(&self) -> &'static str;
    fn status(&self) -> EngineStateInfo;
    fn is_connected(&self) -> bool;
    fn reconnect(&self) -> Result<EngineStateInfo, String>;
    fn start(&self) -> Result<EngineStateInfo, String>;
    fn stop(&self) -> Result<EngineStateInfo, String>;
    fn set_enabled(&self, enabled: bool) -> Result<EngineStateInfo, String>;
    fn supports_boot(&self) -> bool;
    fn set_boot(&self, enabled: bool, active_profile: Option<&ProfileSnapshot>) -> Result<(), String>;
    fn persist_daemon_profile(&self, snap: &ProfileSnapshot, start_at_boot: bool) -> Result<(), String>;
    fn load_daemon_boot_state(&self) -> Result<Option<(String, bool)>, String>;
    // No implicit writes on a live service or when its saved profile is unverified.
    fn may_sync_on_connect(&self, _local: &ProfileSnapshot, boot_name: &str) -> Result<bool, String> {
        Ok(boot_name.is_empty() && !self.status().engine_enabled)
    }
    fn sync_config(&self, payload: &SyncPayload) -> Result<(), String>;
    fn recover_config(&self, payload: &SyncPayload) -> Result<(), String> {
        self.sync_config(payload)
    }
    fn recovery_reason(&self) -> Option<String> { None }
    fn mark_recovered(&self) {}
    fn clear_connections(&self) -> Result<(), String>;
    fn list_running_apps(&self) -> Vec<RunningApp>;
}

#[cfg(not(any(windows, target_os = "linux")))]
struct UnsupportedBackend;

#[cfg(not(any(windows, target_os = "linux")))]
impl EngineBackend for UnsupportedBackend {
    fn platform_name(&self) -> &'static str {
        "Desktop"
    }

    fn status(&self) -> EngineStateInfo {
        EngineStateInfo::disconnected("ProxyVane desktop engine is not supported on this platform.")
    }

    fn is_connected(&self) -> bool {
        false
    }

    fn reconnect(&self) -> Result<EngineStateInfo, String> {
        Err("ProxyVane desktop engine is not supported on this platform.".into())
    }

    fn start(&self) -> Result<EngineStateInfo, String> {
        Err("ProxyVane desktop engine is not supported on this platform.".into())
    }

    fn stop(&self) -> Result<EngineStateInfo, String> {
        Err("ProxyVane desktop engine is not supported on this platform.".into())
    }

    fn set_enabled(&self, _enabled: bool) -> Result<EngineStateInfo, String> {
        Err("ProxyVane desktop engine is not supported on this platform.".into())
    }

    fn supports_boot(&self) -> bool {
        false
    }

    fn set_boot(&self, _enabled: bool, _active_profile: Option<&ProfileSnapshot>) -> Result<(), String> {
        Err("Launch at startup is not supported on this platform.".into())
    }

    fn persist_daemon_profile(&self, _snap: &ProfileSnapshot, _start_at_boot: bool) -> Result<(), String> {
        Err("Daemon profile storage is not supported on this platform.".into())
    }

    fn load_daemon_boot_state(&self) -> Result<Option<(String, bool)>, String> {
        Ok(None)
    }

    fn sync_config(&self, _payload: &SyncPayload) -> Result<(), String> {
        Err("ProxyVane desktop engine is not supported on this platform.".into())
    }

    fn clear_connections(&self) -> Result<(), String> {
        Ok(())
    }

    fn list_running_apps(&self) -> Vec<RunningApp> {
        Vec::new()
    }
}

pub struct EngineClient {
    inner: Arc<dyn EngineBackend>,
}

impl EngineClient {
    pub fn connect(
        on_conn: Arc<dyn Fn(ConnectionLog) + Send + Sync>,
        on_log: Arc<dyn Fn(ActivityLog) + Send + Sync>,
        on_status: Arc<dyn Fn(EngineStateInfo) + Send + Sync>,
    ) -> Self {
        #[cfg(windows)]
        {
            return Self {
                inner: Arc::new(platform::WindowsIpc::connect(on_conn, on_log, on_status)),
            };
        }
        #[cfg(target_os = "linux")]
        {
            return Self {
                inner: Arc::new(platform::LinuxIpc::connect(on_conn, on_log, on_status)),
            };
        }
        #[cfg(not(any(windows, target_os = "linux")))]
        {
            let _ = (on_conn, on_log, on_status);
            Self {
                inner: Arc::new(UnsupportedBackend),
            }
        }
    }

    #[cfg(test)]
    pub fn from_backend(backend: Arc<dyn EngineBackend>) -> Self {
        Self { inner: backend }
    }

    pub fn platform_name(&self) -> &'static str {
        self.inner.platform_name()
    }

    pub fn status(&self) -> EngineStateInfo {
        self.inner.status()
    }

    pub fn is_connected(&self) -> bool {
        self.inner.is_connected()
    }

    pub fn reconnect(&self) -> Result<EngineStateInfo, String> {
        self.inner.reconnect()
    }

    pub fn start(&self) -> Result<EngineStateInfo, String> {
        self.inner.start()
    }

    pub fn stop(&self) -> Result<EngineStateInfo, String> {
        self.inner.stop()
    }

    pub fn set_enabled(&self, enabled: bool) -> Result<EngineStateInfo, String> {
        self.inner.set_enabled(enabled)
    }

    pub fn supports_boot(&self) -> bool {
        self.inner.supports_boot()
    }

    pub fn set_boot(&self, enabled: bool, active_profile: Option<&ProfileSnapshot>) -> Result<(), String> {
        self.inner.set_boot(enabled, active_profile)
    }

    pub fn persist_daemon_profile(&self, snap: &ProfileSnapshot, start_at_boot: bool) -> Result<(), String> {
        self.inner.persist_daemon_profile(snap, start_at_boot)
    }

    pub fn load_daemon_boot_state(&self) -> Result<Option<(String, bool)>, String> {
        self.inner.load_daemon_boot_state()
    }

    pub fn may_sync_on_connect(&self, local: &ProfileSnapshot, boot_name: &str) -> Result<bool, String> {
        self.inner.may_sync_on_connect(local, boot_name)
    }

    pub fn sync_config(&self, payload: &SyncPayload) -> Result<(), String> {
        self.inner.sync_config(payload)
    }

    pub fn recover_config(&self, payload: &SyncPayload) -> Result<(), String> {
        self.inner.recover_config(payload)
    }

    pub fn recovery_reason(&self) -> Option<String> {
        self.inner.recovery_reason()
    }

    pub fn mark_recovered(&self) {
        self.inner.mark_recovered()
    }

    pub fn clear_connections(&self) -> Result<(), String> {
        self.inner.clear_connections()
    }

    pub fn list_running_apps(&self) -> Vec<RunningApp> {
        self.inner.list_running_apps()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::EngineStatus;
    use std::sync::Mutex;

    struct FakeBackend {
        state: Mutex<EngineStateInfo>,
        fail_start: Option<String>,
        fail_connect: Option<String>,
    }

    impl EngineBackend for FakeBackend {
        fn platform_name(&self) -> &'static str { "Fake" }
        fn status(&self) -> EngineStateInfo { self.state.lock().unwrap().clone() }
        fn is_connected(&self) -> bool { self.state.lock().unwrap().connected }
        fn reconnect(&self) -> Result<EngineStateInfo, String> {
            if let Some(ref e) = self.fail_connect {
                let s = EngineStateInfo::disconnected(e.clone());
                *self.state.lock().unwrap() = s;
                return Err(e.clone());
            }
            let s = EngineStateInfo::stopped(true, None);
            *self.state.lock().unwrap() = s.clone();
            Ok(s)
        }
        fn start(&self) -> Result<EngineStateInfo, String> {
            if !self.is_connected() {
                let err = "service not connected".to_string();
                let s = EngineStateInfo::disconnected(err.clone());
                *self.state.lock().unwrap() = s;
                return Err(err);
            }
            if let Some(ref e) = self.fail_start {
                let s = EngineStateInfo::failed(true, e.clone());
                *self.state.lock().unwrap() = s;
                return Err(e.clone());
            }
            let s = EngineStateInfo::running();
            *self.state.lock().unwrap() = s.clone();
            Ok(s)
        }
        fn stop(&self) -> Result<EngineStateInfo, String> {
            let s = EngineStateInfo::stopped(self.is_connected(), None);
            *self.state.lock().unwrap() = s.clone();
            Ok(s)
        }
        fn set_enabled(&self, enabled: bool) -> Result<EngineStateInfo, String> {
            if enabled { self.start() } else { self.stop() }
        }
        fn supports_boot(&self) -> bool { false }
        fn set_boot(&self, _e: bool, _p: Option<&ProfileSnapshot>) -> Result<(), String> {
            Err("unsupported".into())
        }
        fn persist_daemon_profile(&self, _p: &ProfileSnapshot, _b: bool) -> Result<(), String> { Ok(()) }
        fn load_daemon_boot_state(&self) -> Result<Option<(String, bool)>, String> { Ok(None) }
        fn sync_config(&self, _payload: &SyncPayload) -> Result<(), String> { Ok(()) }
        fn clear_connections(&self) -> Result<(), String> { Ok(()) }
        fn list_running_apps(&self) -> Vec<RunningApp> { vec![] }
    }

    #[cfg(not(any(windows, target_os = "linux")))]
    #[test]
    fn unsupported_platform_never_reports_connected_or_started() {
        let client = EngineClient::from_backend(Arc::new(UnsupportedBackend));
        assert!(!client.is_connected());
        assert_eq!(client.status().status, EngineStatus::Disconnected);
        assert!(client.start().is_err());
        assert!(!client.supports_boot());
    }

    #[test]
    fn engine_lifecycle_distinguishes_disconnected_failed_running_stopped() {
        let b = Arc::new(FakeBackend {
            state: Mutex::new(EngineStateInfo::disconnected("service not installed")),
            fail_start: None,
            fail_connect: Some("socket missing".into()),
        });
        let client = EngineClient::from_backend(b);
        assert_eq!(client.status().status, EngineStatus::Disconnected);
        assert!(client.reconnect().is_err());
        assert!(client.start().is_err());

        let b2 = Arc::new(FakeBackend {
            state: Mutex::new(EngineStateInfo::stopped(true, None)),
            fail_start: Some("eBPF attach failed".into()),
            fail_connect: None,
        });
        let c2 = EngineClient::from_backend(b2);
        assert!(c2.start().is_err());
        assert_eq!(c2.status().status, EngineStatus::Failed);
        assert!(c2.status().error.unwrap().contains("eBPF"));

        let b3 = Arc::new(FakeBackend {
            state: Mutex::new(EngineStateInfo::stopped(true, None)),
            fail_start: None,
            fail_connect: None,
        });
        let c3 = EngineClient::from_backend(b3);
        assert_eq!(c3.start().unwrap().status, EngineStatus::Running);
        assert_eq!(c3.stop().unwrap().status, EngineStatus::Stopped);
    }
}
