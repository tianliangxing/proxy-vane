use serde::{Deserialize, Serialize};

fn default_true() -> bool {
    true
}

fn default_exit_endpoint() -> String {
    "https://api.ip.sb/geoip".to_string()
}

fn default_star() -> String {
    "*".to_string()
}

fn default_proto() -> String {
    "TCP".to_string()
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProxyConfig {
    pub id: String,
    #[serde(default)]
    pub name: String,
    #[serde(rename = "type")]
    pub proxy_type: String, // "socks5" | "http" | "chain"
    #[serde(default)]
    pub host: String,
    #[serde(default)]
    pub port: u16,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub password: String,
    #[serde(default = "default_true")]
    pub send_domain: bool,
    #[serde(default)]
    pub chain: Option<Vec<String>>,
    #[serde(default)]
    pub health: Option<ProxyTestResult>,
}

impl std::fmt::Debug for ProxyConfig {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ProxyConfig")
            .field("id", &self.id)
            .field("name", &self.name)
            .field("proxy_type", &self.proxy_type)
            .field("host", &self.host)
            .field("port", &self.port)
            .field("username", &"<redacted>")
            .field("password", &"<redacted>")
            .field("send_domain", &self.send_domain)
            .field("chain", &self.chain)
            .field("health", &self.health)
            .finish()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProxyRule {
    pub id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default = "default_star")]
    pub process_names: String,
    #[serde(default = "default_star")]
    pub target_hosts: String,
    #[serde(default = "default_star")]
    pub target_ports: String,
    #[serde(default = "default_proto")]
    pub protocol: String, // "TCP" | "UDP" | "BOTH"
    #[serde(default = "default_direct")]
    pub action: String, // "DIRECT" | "BLOCK" | "DEFAULT" | proxy id
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub include_localhost: bool,
}

fn default_direct() -> String {
    "DIRECT".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LogFilter {
    pub id: String,
    #[serde(default)]
    pub include: bool,
    #[serde(default = "default_star")]
    pub process: String,
    #[serde(default = "default_star")]
    pub destination: String,
    #[serde(default = "default_star")]
    pub port: String,
    #[serde(default = "default_any")]
    pub proto: String,
    #[serde(default = "default_any")]
    pub action: String,
}

impl LogFilter {
    pub fn validate_and_normalize(&mut self) -> Result<(), String> {
        let p = self.proto.trim();
        self.proto = match p.to_ascii_uppercase().as_str() {
            "ANY" | "ALL" | "" => "All".to_string(),
            "TCP" => "TCP".to_string(),
            "UDP" => "UDP".to_string(),
            _ => {
                return Err(format!(
                    "Invalid log filter protocol '{p}' (expected All, ANY, TCP, or UDP)."
                ));
            }
        };

        let a = self.action.trim();
        self.action = match a.to_ascii_uppercase().as_str() {
            "ANY" | "ALL" | "" => "All".to_string(),
            "PROXY" => "Proxy".to_string(),
            "DIRECT" => "Direct".to_string(),
            "DIRECT (NO RULE)" => "Direct (no rule)".to_string(),
            "BLOCK" => "Block".to_string(),
            _ => {
                return Err(format!(
                    "Invalid log filter action '{a}' (expected All, ANY, Proxy, Direct, Direct (no rule), or Block)."
                ));
            }
        };
        Ok(())
    }

    pub fn matches(&self, log: &ConnectionLog) -> bool {
        let proto_ok = self.proto.eq_ignore_ascii_case("All")
            || self.proto.eq_ignore_ascii_case("ANY")
            || self.proto.eq_ignore_ascii_case(&log.protocol);
        if !proto_ok {
            return false;
        }
        if !Self::action_matches(&self.action, log) {
            return false;
        }
        Self::glob_match_ci(&self.process, &log.process)
            && Self::glob_match_ci(&self.destination, &log.destination)
            && Self::glob_match_ci(&self.port, &log.port)
    }

    pub fn passes(filters: &[LogFilter], log: &ConnectionLog) -> bool {
        if filters.iter().any(|f| !f.include && f.matches(log)) {
            return false;
        }
        let mut has_include = false;
        for f in filters.iter().filter(|f| f.include) {
            has_include = true;
            if f.matches(log) {
                return true;
            }
        }
        !has_include
    }

    fn action_matches(want: &str, log: &ConnectionLog) -> bool {
        match want.trim().to_ascii_uppercase().as_str() {
            "ANY" | "ALL" | "" => true,
            "BLOCK" => log.route_kind.eq_ignore_ascii_case("block"),
            "DIRECT" => log.route_kind.eq_ignore_ascii_case("direct"),
            "DIRECT (NO RULE)" => {
                // Only match entries explicitly labelled "Direct (no rule)".
                // Unknown rule IDs (e.g., Windows/Linux IPC omitting rule metadata) must NOT be misclassified.
                log.route_kind.eq_ignore_ascii_case("direct")
                    && log
                        .route_label
                        .trim()
                        .eq_ignore_ascii_case("Direct (no rule)")
            }
            "PROXY" => log.route_kind.eq_ignore_ascii_case("proxy"),
            _ => false,
        }
    }

    fn glob_match_ci(pattern: &str, value: &str) -> bool {
        let p = pattern.trim();
        if p.is_empty() || p == "*" {
            return true;
        }
        let pat: Vec<char> = p.to_lowercase().chars().collect();
        let val: Vec<char> = value.to_lowercase().chars().collect();
        let (mut pi, mut vi) = (0usize, 0usize);
        let (mut star, mut match_vi) = (None::<usize>, 0usize);
        while vi < val.len() {
            if pi < pat.len() && (pat[pi] == '?' || pat[pi] == val[vi]) {
                pi += 1;
                vi += 1;
            } else if pi < pat.len() && pat[pi] == '*' {
                star = Some(pi);
                match_vi = vi;
                pi += 1;
            } else if let Some(s) = star {
                pi = s + 1;
                match_vi += 1;
                vi = match_vi;
            } else {
                return false;
            }
        }
        while pi < pat.len() && pat[pi] == '*' {
            pi += 1;
        }
        pi == pat.len()
    }
}

fn default_any() -> String {
    "ANY".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConnectionLog {
    pub id: u64,
    pub timestamp: String,
    pub protocol: String,
    pub process: String,
    pub destination: String,
    pub port: String,
    pub route_kind: String, // "proxy" | "direct" | "block"
    pub route_label: String,
    pub matched_rule_id: Option<String>,
    pub matched_rule_name: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ActivityLog {
    pub id: u64,
    pub timestamp: String,
    pub level: String, // "INFO" | "WARN" | "ERROR"
    pub message: String,
}

fn default_schema_version() -> u32 {
    1
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProfileSnapshot {
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    pub name: String,
    #[serde(default)]
    pub proxies: Vec<ProxyConfig>,
    #[serde(default)]
    pub default_proxy_id: Option<String>,
    #[serde(default)]
    pub rules: Vec<ProxyRule>,
    #[serde(default = "default_true")]
    pub dns_enabled: bool,
    #[serde(default = "default_true")]
    pub traffic_logging: bool,
    #[serde(default = "default_true")]
    pub auto_clear_logs: bool,
    #[serde(default)]
    pub log_filters: Vec<LogFilter>,
}

impl ProfileSnapshot {
    pub fn empty(name: impl Into<String>) -> Self {
        Self {
            schema_version: 1,
            name: name.into(),
            proxies: Vec::new(),
            default_proxy_id: None,
            rules: Vec::new(),
            dns_enabled: true,
            traffic_logging: true,
            auto_clear_logs: true,
            log_filters: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppSettings {
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    #[serde(default = "default_profile_name", alias = "ActiveProfileName")]
    pub active_profile: String,
    #[serde(default = "default_true")]
    pub exit_ip_check_enabled: bool,
    #[serde(default = "default_exit_endpoint")]
    pub exit_ip_endpoint: String,
    #[serde(default, alias = "StartWithWindows")]
    pub run_at_startup: bool,
    #[serde(default = "default_true")]
    pub close_to_tray: bool,
}

fn default_profile_name() -> String {
    "Default".to_string()
}

impl Default for AppSettings {
    fn default() -> Self {
        Self {
            schema_version: 1,
            active_profile: default_profile_name(),
            exit_ip_check_enabled: true,
            exit_ip_endpoint: default_exit_endpoint(),
            run_at_startup: false,
            close_to_tray: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RunningApp {
    pub name: String,
    pub process: String,
    pub pid: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PickedApp {
    pub name: String,
    pub process: String,
    pub patterns: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProxyTestStep {
    pub key: String,
    pub ok: bool,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProxyTestResult {
    pub status: String, // "ok" | "warn" | "error"
    pub latency_ms: Option<u32>,
    pub udp_supported: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub udp_status: Option<String>, // "verified" | "associated" | "unsupported" | "failed" | "untested"
    pub exit_ip: Option<String>,
    pub exit_region: Option<String>,
    pub checked_at: String,
    pub steps: Vec<ProxyTestStep>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EngineStatus {
    Disconnected,
    Starting,
    Running,
    Stopped,
    Failed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EngineStateInfo {
    pub status: EngineStatus,
    pub connected: bool,
    pub engine_enabled: bool,
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_stage: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_code: Option<u32>,
}

impl EngineStateInfo {
    pub fn disconnected(error: impl Into<String>) -> Self {
        Self {
            status: EngineStatus::Disconnected,
            connected: false,
            engine_enabled: false,
            error: Some(error.into()),
            error_stage: None,
            error_code: None,
        }
    }

    #[cfg_attr(not(any(windows, target_os = "linux")), allow(dead_code))]
    pub fn starting() -> Self {
        Self {
            status: EngineStatus::Starting,
            connected: true,
            engine_enabled: false,
            error: None,
            error_stage: None,
            error_code: None,
        }
    }

    #[cfg_attr(not(any(windows, target_os = "linux", test)), allow(dead_code))]
    pub fn running() -> Self {
        Self {
            status: EngineStatus::Running,
            connected: true,
            engine_enabled: true,
            error: None,
            error_stage: None,
            error_code: None,
        }
    }

    #[cfg_attr(not(any(windows, target_os = "linux", test)), allow(dead_code))]
    pub fn stopped(connected: bool, error: Option<String>) -> Self {
        Self {
            status: EngineStatus::Stopped,
            connected,
            engine_enabled: false,
            error,
            error_stage: None,
            error_code: None,
        }
    }

    pub fn failed(connected: bool, error: impl Into<String>) -> Self {
        Self::failed_with_diagnostics(connected, error, None, None)
    }

    pub fn failed_with_diagnostics(
        connected: bool,
        error: impl Into<String>,
        error_stage: Option<String>,
        error_code: Option<u32>,
    ) -> Self {
        Self {
            status: EngineStatus::Failed,
            connected,
            engine_enabled: false,
            error: Some(error.into()),
            error_stage,
            error_code,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StorageNotice {
    pub level: String, // "WARN" | "ERROR"
    pub message: String,
    pub backup_path: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateInfo {
    #[serde(default)]
    pub status: String, // "unsupported" | "error" | "upToDate" | "available"
    pub is_update_available: bool,
    pub latest_version: String,
    pub download_url: Option<String>,
    pub error: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_conn(
        proto: &str,
        proc_name: &str,
        dest: &str,
        port: &str,
        kind: &str,
        label: &str,
    ) -> ConnectionLog {
        ConnectionLog {
            id: 1,
            timestamp: "12:00:00".into(),
            protocol: proto.into(),
            process: proc_name.into(),
            destination: dest.into(),
            port: port.into(),
            route_kind: kind.into(),
            route_label: label.into(),
            matched_rule_id: None,
            matched_rule_name: None,
        }
    }

    #[test]
    fn log_filter_normalizes_any_and_rejects_invalid() {
        let mut f = LogFilter {
            id: "1".into(),
            include: false,
            process: "*".into(),
            destination: "*".into(),
            port: "*".into(),
            proto: "ANY".into(),
            action: "any".into(),
        };
        f.validate_and_normalize().unwrap();
        assert_eq!(f.proto, "All");
        assert_eq!(f.action, "All");

        let mut bad_proto = f.clone();
        bad_proto.proto = "BOTH".into();
        assert!(bad_proto.validate_and_normalize().is_err());

        let mut bad_action = f;
        bad_action.action = "BLOCKED".into();
        assert!(bad_action.validate_and_normalize().is_err());
    }

    #[test]
    fn log_filter_matches_and_excludes_before_buffer() {
        let mut excl = LogFilter {
            id: "e1".into(),
            include: false,
            process: "mDNS*".into(),
            destination: "*".into(),
            port: "53*".into(),
            proto: "UDP".into(),
            action: "Direct (no rule)".into(),
        };
        excl.validate_and_normalize().unwrap();
        let noise = sample_conn(
            "UDP",
            "mDNSResponder",
            "224.0.0.251",
            "5353",
            "direct",
            "Direct (no rule)",
        );
        let tcp_ok = sample_conn("TCP", "curl", "example.com", "443", "proxy", "SOCKS5");
        assert!(!LogFilter::passes(&[excl.clone()], &noise));
        assert!(LogFilter::passes(&[excl.clone()], &tcp_ok));
        // Windows/Linux IPC emits matched_rule_id=None with label "Direct": must NOT match "Direct (no rule)".
        let unknown_direct = sample_conn(
            "UDP",
            "mDNSResponder",
            "224.0.0.251",
            "5353",
            "direct",
            "Direct",
        );
        assert!(LogFilter::passes(&[excl], &unknown_direct));
    }

    #[test]
    fn engine_failure_carries_optional_startup_diagnostics() {
        let state = EngineStateInfo::failed_with_diagnostics(
            true,
            "WinDivert open failed",
            Some("windivert-open".into()),
            Some(1450),
        );
        assert_eq!(state.error_stage.as_deref(), Some("windivert-open"));
        assert_eq!(state.error_code, Some(1450));
        let json = serde_json::to_value(state).unwrap();
        assert_eq!(json["errorStage"], "windivert-open");
        assert_eq!(json["errorCode"], 1450);

        let legacy = serde_json::to_value(EngineStateInfo::failed(true, "legacy")).unwrap();
        assert!(legacy.get("errorStage").is_none());
        assert!(legacy.get("errorCode").is_none());
    }

    #[test]
    fn proxy_credentials_are_redacted_from_config_snapshot_and_sync_debug() {
        let proxy = ProxyConfig {
            id: "p1".into(),
            name: "Authenticated proxy".into(),
            proxy_type: "socks5".into(),
            host: "proxy.example".into(),
            port: 1080,
            username: "sensitive-username".into(),
            password: "sensitive-password".into(),
            send_domain: true,
            chain: None,
            health: None,
        };
        let mut snapshot = ProfileSnapshot::empty("Private");
        snapshot.proxies.push(proxy.clone());
        let payload = crate::config_sync::SyncPayload::from_snapshot(&snapshot);

        for debug in [
            format!("{proxy:?}"),
            format!("{snapshot:?}"),
            format!("{payload:?}"),
        ] {
            assert!(!debug.contains("sensitive-username"), "{debug}");
            assert!(!debug.contains("sensitive-password"), "{debug}");
            assert!(debug.contains("<redacted>"), "{debug}");
        }
    }
}
