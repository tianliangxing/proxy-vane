// Platform-independent configuration validation and atomic sync helpers.
// Used by both Linux (Unix socket batch) and Windows (Named Pipe add-before-delete) IPC clients.
use crate::models::{ProfileSnapshot, ProxyConfig, ProxyRule};
use std::collections::{HashMap, HashSet};

#[derive(Debug, Clone)]
#[cfg_attr(not(any(windows, target_os = "linux", test)), allow(dead_code))]
pub struct SyncPayload {
    pub proxies: Vec<ProxyConfig>,
    pub default_proxy_id: Option<String>,
    pub rules: Vec<ProxyRule>,
    #[cfg_attr(windows, allow(dead_code))]
    pub dns_enabled: bool,
    pub traffic_logging: bool,
}

impl SyncPayload {
    pub fn from_snapshot(snap: &ProfileSnapshot) -> Self {
        Self {
            proxies: snap.proxies.clone(),
            default_proxy_id: snap.default_proxy_id.clone(),
            rules: snap.rules.clone(),
            dns_enabled: snap.dns_enabled,
            traffic_logging: snap.traffic_logging,
        }
    }
}

fn has_control_char(s: &str) -> bool {
    s.bytes().any(|b| b < 0x20 || b == 0x7F)
}

fn validate_port_list(ports: &str, rule_label: &str) -> Result<(), String> {
    let trimmed = ports.trim();
    if trimmed.is_empty() || trimmed == "*" {
        return Ok(());
    }
    for raw in trimmed.split(|c| c == ';' || c == ',') {
        let tok = raw.trim();
        if tok.is_empty() {
            continue;
        }
        if tok == "*" {
            continue;
        }
        if let Some((start_s, end_s)) = tok.split_once('-') {
            let start = start_s
                .trim()
                .parse::<u16>()
                .ok()
                .filter(|&p| p >= 1)
                .ok_or_else(|| format!("Rule '{rule_label}': invalid port range start in '{tok}'"))?;
            let end = end_s
                .trim()
                .parse::<u16>()
                .ok()
                .filter(|&p| p >= 1)
                .ok_or_else(|| format!("Rule '{rule_label}': invalid port range end in '{tok}'"))?;
            if start > end {
                return Err(format!(
                    "Rule '{rule_label}': port range '{tok}' has start > end"
                ));
            }
        } else {
            let p = tok
                .parse::<u16>()
                .ok()
                .filter(|&v| v >= 1)
                .ok_or_else(|| format!("Rule '{rule_label}': invalid port '{tok}' (expected 1-65535)"))?;
            let _ = p;
        }
    }
    Ok(())
}

/// Validates proxies, chains, default proxy reference, and rules BEFORE any IPC mutation happens.
pub fn validate_config(
    proxies: &[ProxyConfig],
    default_proxy_id: Option<&str>,
    rules: &[ProxyRule],
) -> Result<(), String> {
    let mut by_id: HashMap<&str, &ProxyConfig> = HashMap::new();
    let mut seen_ids: HashSet<&str> = HashSet::new();

    for (idx, p) in proxies.iter().enumerate() {
        let label = if p.name.trim().is_empty() {
            format!("#{}", idx + 1)
        } else {
            p.name.trim().to_string()
        };
        if p.id.trim().is_empty() {
            return Err(format!("Proxy '{label}' has an empty id"));
        }
        if !seen_ids.insert(p.id.as_str()) {
            return Err(format!("Duplicate proxy id '{}' ({label})", p.id));
        }
        if has_control_char(&p.id)
            || has_control_char(&p.name)
            || has_control_char(&p.host)
            || has_control_char(&p.username)
            || has_control_char(&p.password)
        {
            return Err(format!("Proxy '{label}' contains control characters"));
        }
        let kind = p.proxy_type.to_ascii_lowercase();
        match kind.as_str() {
            "socks5" | "http" => {
                let host = p.host.trim();
                if host.is_empty() || host.chars().any(char::is_whitespace) {
                    return Err(format!(
                        "Proxy '{label}' has an empty or invalid host '{}'",
                        p.host
                    ));
                }
                if p.port == 0 {
                    return Err(format!(
                        "Proxy '{label}' has invalid port 0 (expected 1-65535)"
                    ));
                }
            }
            "chain" => {}
            other => {
                return Err(format!(
                    "Proxy '{label}' has unsupported type '{other}' (expected socks5, http, or chain)"
                ));
            }
        }
        by_id.insert(p.id.as_str(), p);
    }

    // Validate chain hops: never silently drop missing or invalid nodes.
    for (idx, p) in proxies.iter().enumerate() {
        if !p.proxy_type.trim().eq_ignore_ascii_case("chain") {
            continue;
        }
        let label = if p.name.trim().is_empty() {
            format!("chain #{}", idx + 1)
        } else {
            p.name.trim().to_string()
        };
        let hops = p
            .chain
            .as_deref()
            .ok_or_else(|| format!("Chain '{label}' is missing its hop list"))?;
        if hops.len() < 2 || hops.len() > 6 {
            return Err(format!(
                "Chain '{label}' must contain between 2 and 6 proxy hops (found {})",
                hops.len()
            ));
        }
        for (hidx, hop_id) in hops.iter().enumerate() {
            let target = by_id.get(hop_id.as_str()).ok_or_else(|| {
                format!(
                    "Chain '{label}' hop #{} references missing proxy id '{hop_id}'",
                    hidx + 1
                )
            })?;
            if target.proxy_type.trim().eq_ignore_ascii_case("chain") {
                return Err(format!(
                    "Chain '{label}' hop #{} references another chain '{hop_id}' (nested chains are not supported)",
                    hidx + 1
                ));
            }
        }
    }

    if let Some(def_id) = default_proxy_id.map(str::trim).filter(|s| !s.is_empty()) {
        if !by_id.contains_key(def_id) {
            return Err(format!(
                "Default proxy id '{def_id}' does not match any configured proxy"
            ));
        }
    }

    for (idx, r) in rules.iter().enumerate() {
        let label = if r.name.trim().is_empty() {
            format!("#{}", idx + 1)
        } else {
            r.name.trim().to_string()
        };
        if has_control_char(&r.name)
            || has_control_char(&r.process_names)
            || has_control_char(&r.target_hosts)
            || has_control_char(&r.target_ports)
            || has_control_char(&r.action)
        {
            return Err(format!("Rule '{label}' contains control characters"));
        }
        let proto = r.protocol.trim().to_ascii_uppercase();
        if !matches!(proto.as_str(), "TCP" | "UDP" | "BOTH") {
            return Err(format!(
                "Rule '{label}' has invalid protocol '{}' (expected TCP, UDP, or BOTH)",
                r.protocol
            ));
        }
        validate_port_list(&r.target_ports, &label)?;
        let action = r.action.trim();
        match action {
            "DIRECT" | "BLOCK" | "DEFAULT" => {}
            proxy_id => {
                if !by_id.contains_key(proxy_id) {
                    return Err(format!(
                        "Rule '{label}' references missing proxy id '{proxy_id}'"
                    ));
                }
            }
        }
    }

    Ok(())
}

#[cfg(any(windows, target_os = "linux", test))]
pub fn is_ip_token(token: &str) -> bool {
    let has_colon = token.contains(':');
    let mut has_digit_or_star = false;
    for c in token.chars() {
        let digit = c.is_ascii_digit();
        let hex = c.is_ascii_hexdigit();
        let punct = matches!(c, '.' | '-' | '/' | '*' | ':');
        if digit || c == '*' {
            has_digit_or_star = true;
        }
        if !(digit || punct || (has_colon && hex)) {
            return false;
        }
    }
    has_digit_or_star || has_colon
}

/// Splits unified target_hosts string into (ip_hosts, domains) matching Windows/profile/profile.c PB_HostsSplit.
#[cfg(any(windows, target_os = "linux", test))]
pub fn split_hosts_and_domains(merged: &str) -> (String, String) {
    let mut ips = Vec::new();
    let mut domains = Vec::new();
    let mut saw_any = false;

    for part in merged.split(|c| c == ';' || c == ',') {
        let tok = part.trim();
        if tok.is_empty() {
            continue;
        }
        if tok == "*" {
            saw_any = true;
            continue;
        }
        if is_ip_token(tok) {
            ips.push(tok);
        } else {
            domains.push(tok);
        }
    }

    if saw_any || (ips.is_empty() && domains.is_empty()) {
        return ("*".to_string(), "*".to_string());
    }
    let hosts_out = if ips.is_empty() {
        "*".to_string()
    } else {
        ips.join(";")
    };
    let doms_out = if domains.is_empty() {
        "*".to_string()
    } else {
        domains.join(";")
    };
    (hosts_out, doms_out)
}

/// Resolves the effective default proxy ID (explicit default if present, else first proxy).
#[cfg(any(windows, test))]
pub fn resolve_default_proxy_id<'a>(
    proxies: &'a [ProxyConfig],
    default_proxy_id: Option<&'a str>,
) -> Option<&'a str> {
    if let Some(id) = default_proxy_id.map(str::trim).filter(|s| !s.is_empty()) {
        if proxies.iter().any(|p| p.id == id) {
            return Some(id);
        }
    }
    proxies.first().map(|p| p.id.as_str())
}

// =============================================================================
// Only one request may mutate runtime state. Older daemons reject this command
// before any clear/add calls. Never fall back to a destructive first batch.
#[cfg(any(target_os = "linux", test))]
pub trait LinuxBatchTransport {
    fn rpc(&self, cmd: &str, args: &[&str]) -> Result<Vec<String>, String>;
}

#[cfg(any(target_os = "linux", test))]
pub fn may_sync_linux_on_connect<T: LinuxBatchTransport>(
    transport: &T,
    local: &ProfileSnapshot,
    boot_name: &str,
) -> Result<bool, String> {
    // hello distinguishes a paused running engine from a stopped one. Neither
    // its live rules nor CLI edits can be inferred from the boot profile.
    let hello = transport.rpc("hello", &["1"])?;
    if hello.get(1).map(String::as_str) != Some("0") {
        return Ok(false);
    }
    if boot_name.is_empty() {
        return Ok(transport.rpc("store.list", &[])?.is_empty());
    }
    if boot_name != local.name {
        return Ok(false);
    }
    let saved = transport.rpc("store.get", &[&local.name])?;
    let raw = saved.first().ok_or("Missing service profile")?;
    let actual: serde_json::Value = serde_json::from_str(raw).map_err(|_| "Invalid service profile")?;
    let expected: serde_json::Value = serde_json::from_str(&crate::profile_store::export_pbprofile_json(local)?)
        .map_err(|_| "Invalid local profile")?;
    Ok(actual == expected)
}

#[cfg(any(target_os = "linux", test))]
pub fn apply_linux_batch<T: LinuxBatchTransport>(transport: &T, p: &SyncPayload) -> Result<(), String> {
    validate_config(&p.proxies, p.default_proxy_id.as_deref(), &p.rules)?;
    let mut snap = ProfileSnapshot::empty("Runtime");
    snap.proxies = p.proxies.clone();
    snap.default_proxy_id = p.default_proxy_id.clone();
    snap.rules = p.rules.clone();
    snap.dns_enabled = p.dns_enabled;
    snap.traffic_logging = p.traffic_logging;
    let data = crate::profile_store::export_pbprofile_json(&snap)?;
    transport.rpc("profile.replace", &[&data])
        .map_err(|e| format!("Profile replacement failed (requires updated Linux service): {e}"))?;
    Ok(())
}

#[cfg(target_os = "linux")]
pub fn recover_linux_batch<T: LinuxBatchTransport>(transport: &T, p: &SyncPayload) -> Result<(), String> {
    validate_config(&p.proxies, p.default_proxy_id.as_deref(), &p.rules)?;
    let mut snap = ProfileSnapshot::empty("Runtime");
    snap.proxies = p.proxies.clone();
    snap.default_proxy_id = p.default_proxy_id.clone();
    snap.rules = p.rules.clone();
    snap.dns_enabled = p.dns_enabled;
    snap.traffic_logging = p.traffic_logging;
    let data = crate::profile_store::export_pbprofile_json(&snap)?;
    transport.rpc("profile.replace", &[&data, "recover"])
        .map_err(|e| format!("Profile recovery failed (requires updated Linux service): {e}"))?;
    Ok(())
}

// =============================================================================
// Windows add-before-delete atomic sync
// =============================================================================

#[cfg(any(windows, test))]
pub const MAX_WINDOWS_PROXIES: usize = 32;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[cfg(any(windows, test))]
pub enum WindowsProxyDef {
    Plain {
        ptype: u32,
        host: String,
        port: u16,
        user: Option<String>,
        pass: Option<String>,
        send_domain: bool,
    },
    Chain {
        hop_engine_ids: Vec<u32>,
    },
}

#[derive(Debug, Clone, Default)]
#[cfg(any(windows, test))]
pub struct WindowsAppliedState {
    pub proxy_ids: Vec<u32>,
    #[allow(dead_code)]
    pub proxy_map: HashMap<String, u32>,
    pub proxy_defs: HashMap<u32, WindowsProxyDef>,
    pub deferred_delete_ids: Vec<u32>,
    pub traffic_logging: Option<bool>,
    #[allow(dead_code)]
    pub rule_ids: Vec<u32>,
}

#[cfg(any(windows, test))]
pub trait WindowsPipeTransport {
    fn add_proxy(
        &self,
        ptype: u32,
        host: &str,
        port: u16,
        user: Option<&str>,
        pass: Option<&str>,
        send_domain: bool,
    ) -> Result<u32, String>;
    fn delete_proxy(&self, id: u32) -> Result<(), String>;
    fn add_rule(
        &self,
        process_names: &str,
        hosts: &str,
        ports: &str,
        domains: &str,
        proto: u32,
        action: u32,
        proxy_cfg_id: u32,
        include_localhost: bool,
    ) -> Result<u32, String>;
    fn disable_rule(&self, id: u32) -> Result<(), String>;
    fn rule_transaction(&self, mode: u32) -> Result<(), String>;
    fn set_traffic_logging(&self, enabled: bool) -> Result<(), String>;
}

/// Validates and applies proxies and rules on Windows while enforcing `MAX_WINDOWS_PROXIES` (32):
/// reuses identical existing plain/chain proxy definitions before adding new ones, pre-checks slot
/// capacity before mutating the service, and only rolls back newly added IDs on failure.
#[cfg(any(windows, test))]
pub fn apply_windows_atomic<T: WindowsPipeTransport>(
    transport: &T,
    candidate: &SyncPayload,
    current: &WindowsAppliedState,
) -> Result<WindowsAppliedState, String> {
    validate_config(
        &candidate.proxies,
        candidate.default_proxy_id.as_deref(),
        &candidate.rules,
    )?;

    if candidate.proxies.len() > MAX_WINDOWS_PROXIES {
        return Err(format!(
            "Configuration has {} proxies, exceeding the Windows service limit of {MAX_WINDOWS_PROXIES}. Previous configuration remains active.",
            candidate.proxies.len()
        ));
    }

    // Retry deferred deletions first so previously stuck slots are reclaimed before capacity pre-check.
    let mut active_proxy_ids: Vec<u32> = Vec::with_capacity(current.proxy_ids.len());
    let mut active_proxy_defs: HashMap<u32, WindowsProxyDef> = HashMap::new();
    let mut still_deferred: Vec<u32> = Vec::new();
    for &pid in &current.proxy_ids {
        if current.deferred_delete_ids.contains(&pid) {
            if transport.delete_proxy(pid).is_ok() {
                continue;
            }
            still_deferred.push(pid);
        }
        active_proxy_ids.push(pid);
        if let Some(def) = current.proxy_defs.get(&pid) {
            active_proxy_defs.insert(pid, def.clone());
        }
    }

    // Build reusable pools from the currently active (non-deferred) engine state (unclaimed IDs only).
    let mut reusable_by_def: HashMap<WindowsProxyDef, Vec<u32>> = HashMap::new();
    for &id in &active_proxy_ids {
        if still_deferred.contains(&id) {
            continue;
        }
        if let Some(def) = active_proxy_defs.get(&id) {
            reusable_by_def.entry(def.clone()).or_default().push(id);
        }
    }

    let mut new_proxy_map: HashMap<String, u32> = HashMap::new();
    let mut new_proxy_defs: HashMap<u32, WindowsProxyDef> = HashMap::new();
    let mut reused_ids: HashSet<u32> = HashSet::new();
    let mut plain_to_add: Vec<(&ProxyConfig, WindowsProxyDef)> = Vec::new();

    // Plan plain proxies: reuse identical existing definitions first.
    for p in candidate
        .proxies
        .iter()
        .filter(|p| !p.proxy_type.eq_ignore_ascii_case("chain"))
    {
        let ptype = if p.proxy_type.eq_ignore_ascii_case("socks5") {
            1u32
        } else {
            0u32
        };
        let user = if p.username.is_empty() {
            None
        } else {
            Some(p.username.clone())
        };
        let pass = if p.password.is_empty() {
            None
        } else {
            Some(p.password.clone())
        };
        let def = WindowsProxyDef::Plain {
            ptype,
            host: p.host.trim().to_string(),
            port: p.port,
            user,
            pass,
            send_domain: p.send_domain,
        };
        if let Some(pool) = reusable_by_def.get_mut(&def) {
            if let Some(id) = pool.pop() {
                new_proxy_map.insert(p.id.clone(), id);
                new_proxy_defs.insert(id, def);
                reused_ids.insert(id);
                continue;
            }
        }
        plain_to_add.push((p, def));
    }

    // Plan chain proxies: reuse only when every resolved hop engine ID matches an existing chain.
    // Chains whose hops are newly added cannot match an existing engine ID and will be added.
    let mut chain_to_add: Vec<&ProxyConfig> = Vec::new();
    for p in candidate
        .proxies
        .iter()
        .filter(|p| p.proxy_type.eq_ignore_ascii_case("chain"))
    {
        let hops = p
            .chain
            .as_ref()
            .ok_or_else(|| format!("Chain '{}' is missing hop list", p.name))?;
        let resolved: Option<Vec<u32>> = hops
            .iter()
            .map(|h| new_proxy_map.get(h).copied())
            .collect();
        if let Some(hop_engine_ids) = resolved {
            let def = WindowsProxyDef::Chain { hop_engine_ids };
            if let Some(pool) = reusable_by_def.get_mut(&def) {
                if let Some(id) = pool.pop() {
                    new_proxy_map.insert(p.id.clone(), id);
                    new_proxy_defs.insert(id, def);
                    reused_ids.insert(id);
                    continue;
                }
            }
        }
        chain_to_add.push(p);
    }

    // Pre-check slot capacity BEFORE mutating the service or opening a transaction.
    let current_slots = active_proxy_ids.len();
    let new_needed = plain_to_add.len() + chain_to_add.len();
    if current_slots + new_needed > MAX_WINDOWS_PROXIES {
        return Err(format!(
            "Applying this change requires {current_slots} existing + {new_needed} new proxy slot(s), exceeding the Windows service limit of {MAX_WINDOWS_PROXIES}. Remove unused proxies or apply in smaller steps. Previous configuration remains active."
        ));
    }

    let mut added_proxy_ids: Vec<u32> = Vec::new();
    let mut added_rule_ids: Vec<u32> = Vec::new();

    transport.rule_transaction(1)?;
    let rollback = |transport: &T, _rules: &[u32], proxies: &[u32]| -> Result<(), String> {
        let mut errs = Vec::new();
        if let Err(e) = transport.rule_transaction(3) { errs.push(e); }
        for &pid in proxies.iter().rev() {
            if let Err(e) = transport.delete_proxy(pid) {
                errs.push(format!("delete_proxy({pid}): {e}"));
            }
        }
        if errs.is_empty() {
            Ok(())
        } else {
            Err(errs.join("; "))
        }
    };

    // 1. Add only new/modified ordinary proxies
    for (p, def) in plain_to_add {
        let (ptype, host, port, user, pass, send_domain) = match &def {
            WindowsProxyDef::Plain { ptype, host, port, user, pass, send_domain } => {
                (*ptype, host.as_str(), *port, user.as_deref(), pass.as_deref(), *send_domain)
            }
            WindowsProxyDef::Chain { .. } => unreachable!(),
        };
        match transport.add_proxy(ptype, host, port, user, pass, send_domain) {
            Ok(id) if id > 0 => {
                new_proxy_map.insert(p.id.clone(), id);
                new_proxy_defs.insert(id, def);
                added_proxy_ids.push(id);
            }
            Ok(_) => {
                let rb = rollback(transport, &added_rule_ids, &added_proxy_ids);
                return Err(format_win_rollback_err(
                    format!("Service rejected proxy '{}'", p.name),
                    rb,
                ));
            }
            Err(e) => {
                let rb = rollback(transport, &added_rule_ids, &added_proxy_ids);
                return Err(format_win_rollback_err(
                    format!("Failed to add proxy '{}': {e}", p.name),
                    rb,
                ));
            }
        }
    }

    // 2. Add only new/modified chain proxies (all hops guaranteed present in new_proxy_map)
    for p in chain_to_add {
        let hops = match p.chain.as_ref() {
            Some(h) => h,
            None => {
                let rb = rollback(transport, &added_rule_ids, &added_proxy_ids);
                return Err(format_win_rollback_err(
                    format!("Chain '{}' is missing hop list", p.name),
                    rb,
                ));
            }
        };
        let mut hop_engine_ids = Vec::with_capacity(hops.len());
        let mut hop_ids = Vec::with_capacity(hops.len());
        for h in hops {
            match new_proxy_map.get(h) {
                Some(&hid) => {
                    hop_engine_ids.push(hid);
                    hop_ids.push(hid.to_string());
                }
                None => {
                    let rb = rollback(transport, &added_rule_ids, &added_proxy_ids);
                    return Err(format_win_rollback_err(
                        format!("Chain '{}' references missing hop proxy '{h}'", p.name),
                        rb,
                    ));
                }
            }
        }
        match transport.add_proxy(2, &hop_ids.join(","), 0, None, None, true) {
            Ok(id) if id > 0 => {
                new_proxy_map.insert(p.id.clone(), id);
                new_proxy_defs.insert(id, WindowsProxyDef::Chain { hop_engine_ids });
                added_proxy_ids.push(id);
            }
            Ok(_) => {
                let rb = rollback(transport, &added_rule_ids, &added_proxy_ids);
                return Err(format_win_rollback_err(
                    format!("Service rejected chain '{}'", p.name),
                    rb,
                ));
            }
            Err(e) => {
                let rb = rollback(transport, &added_rule_ids, &added_proxy_ids);
                return Err(format_win_rollback_err(
                    format!("Failed to add chain '{}': {e}", p.name),
                    rb,
                ));
            }
        }
    }

    // 3. Add all new rules
    let def_cfg = resolve_default_proxy_id(&candidate.proxies, candidate.default_proxy_id.as_deref())
        .and_then(|id| new_proxy_map.get(id).copied())
        .unwrap_or(0);

    for (idx, r) in candidate.rules.iter().enumerate() {
        let rlabel = if r.name.trim().is_empty() {
            format!("#{}", idx + 1)
        } else {
            r.name.trim().to_string()
        };
        let proto = match r.protocol.trim().to_ascii_uppercase().as_str() {
            "TCP" => 0u32,
            "UDP" => 1u32,
            _ => 2u32,
        };
        let (action, cfg_id) = match r.action.trim() {
            "DIRECT" => (1u32, 0u32),
            "BLOCK" => (2u32, 0u32),
            "DEFAULT" => (0u32, def_cfg),
            id => match new_proxy_map.get(id) {
                Some(&mid) => (0u32, mid),
                None => {
                    let rb = rollback(transport, &added_rule_ids, &added_proxy_ids);
                    return Err(format_win_rollback_err(
                        format!("Rule '{rlabel}' references unregistered proxy '{id}'"),
                        rb,
                    ));
                }
            },
        };
        let (hosts_str, domains_str) = split_hosts_and_domains(&r.target_hosts);
        let rid = match transport.add_rule(
            &r.process_names,
            &hosts_str,
            &r.target_ports,
            &domains_str,
            proto,
            action,
            cfg_id,
            r.include_localhost,
        ) {
            Ok(id) if id > 0 => id,
            Ok(_) => {
                let rb = rollback(transport, &added_rule_ids, &added_proxy_ids);
                return Err(format_win_rollback_err(
                    format!("Service rejected rule '{rlabel}'"),
                    rb,
                ));
            }
            Err(e) => {
                let rb = rollback(transport, &added_rule_ids, &added_proxy_ids);
                return Err(format_win_rollback_err(
                    format!("Failed to add rule '{rlabel}': {e}"),
                    rb,
                ));
            }
        };
        added_rule_ids.push(rid);
        if !r.enabled {
            if let Err(e) = transport.disable_rule(rid) {
                let rb = rollback(transport, &added_rule_ids, &added_proxy_ids);
                return Err(format_win_rollback_err(
                    format!("Failed to disable rule '{rlabel}': {e}"),
                    rb,
                ));
            }
        }
    }

    // Commit rule transaction BEFORE mutating traffic logging so a failed commit never leaves logging drifted.
    if let Err(e) = transport.rule_transaction(2) {
        return Err(format_win_rollback_err(e, rollback(transport, &added_rule_ids, &added_proxy_ids)));
    }
    let mut confirmed_logging = current.traffic_logging;
    if current.traffic_logging != Some(candidate.traffic_logging) {
        if let Err(e) = transport.set_traffic_logging(candidate.traffic_logging) {
            eprintln!("ProxyVane: rules committed, but updating traffic logging failed: {e}");
        } else {
            confirmed_logging = Some(candidate.traffic_logging);
        }
    }
    // Publication retired all old rules under one exclusive lock. Delete only
    // old IDs that are no longer reused by the committed state; keep any ID whose
    // cleanup failed in deferred_delete_ids so the next sync retries and reclaims its slot.
    let mut final_proxy_ids = Vec::new();
    let mut final_proxy_defs = new_proxy_defs;
    let mut next_deferred = Vec::new();
    for &pid in active_proxy_ids.iter().rev() {
        if reused_ids.contains(&pid) {
            continue;
        }
        if let Err(e) = transport.delete_proxy(pid) {
            eprintln!("ProxyVane: cleanup of proxy {pid} deferred: {e}");
            final_proxy_ids.push(pid);
            next_deferred.push(pid);
            if let Some(def) = active_proxy_defs.get(&pid) {
                final_proxy_defs.insert(pid, def.clone());
            }
        }
    }
    final_proxy_ids.reverse();
    next_deferred.reverse();
    for &pid in &active_proxy_ids {
        if reused_ids.contains(&pid) {
            final_proxy_ids.push(pid);
        }
    }
    final_proxy_ids.extend(added_proxy_ids);

    Ok(WindowsAppliedState {
        proxy_ids: final_proxy_ids,
        proxy_map: new_proxy_map,
        proxy_defs: final_proxy_defs,
        deferred_delete_ids: next_deferred,
        traffic_logging: confirmed_logging,
        rule_ids: added_rule_ids,
    })
}

#[cfg(any(windows, test))]
fn format_win_rollback_err(err: String, rb: Result<(), String>) -> String {
    match rb {
        Ok(()) => format!("{err}. Rolled back partial changes; previous configuration remains active."),
        Err(rb_err) => format!("{err}. CRITICAL: partial rollback also failed ({rb_err})."),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    fn mk_proxy(id: &str, name: &str, ptype: &str, host: &str, port: u16) -> ProxyConfig {
        ProxyConfig {
            id: id.into(),
            name: name.into(),
            proxy_type: ptype.into(),
            host: host.into(),
            port,
            username: String::new(),
            password: String::new(),
            send_domain: true,
            chain: None,
            health: None,
        }
    }

    fn mk_chain(id: &str, name: &str, hops: Vec<&str>) -> ProxyConfig {
        ProxyConfig {
            id: id.into(),
            name: name.into(),
            proxy_type: "chain".into(),
            host: String::new(),
            port: 0,
            username: String::new(),
            password: String::new(),
            send_domain: true,
            chain: Some(hops.into_iter().map(String::from).collect()),
            health: None,
        }
    }

    fn mk_rule(id: &str, name: &str, action: &str, enabled: bool) -> ProxyRule {
        ProxyRule {
            id: id.into(),
            name: name.into(),
            process_names: "*".into(),
            target_hosts: "example.com".into(),
            target_ports: "443".into(),
            protocol: "TCP".into(),
            action: action.into(),
            enabled,
            include_localhost: false,
        }
    }

    struct MockLinux {
        calls: RefCell<Vec<String>>,
        next_id: RefCell<u32>,
        fail_on_call: RefCell<Option<(String, usize)>>,
        seen_counts: RefCell<HashMap<String, usize>>,
    }

    impl MockLinux {
        fn new() -> Self {
            Self {
                calls: RefCell::new(Vec::new()),
                next_id: RefCell::new(1),
                fail_on_call: RefCell::new(None),
                seen_counts: RefCell::new(HashMap::new()),
            }
        }
        fn fail_nth(&self, cmd: &str, n: usize) {
            *self.fail_on_call.borrow_mut() = Some((cmd.to_string(), n));
        }
    }

    impl LinuxBatchTransport for MockLinux {
        fn rpc(&self, cmd: &str, args: &[&str]) -> Result<Vec<String>, String> {
            self.calls
                .borrow_mut()
                .push(format!("{cmd}({})", args.join(",")));
            let mut counts = self.seen_counts.borrow_mut();
            let c = counts.entry(cmd.to_string()).or_insert(0);
            *c += 1;
            if let Some((ref fcmd, fnth)) = *self.fail_on_call.borrow() {
                if fcmd == cmd && *c == fnth {
                    return Err(format!("injected failure on {cmd} #{fnth}"));
                }
            }
            if cmd == "proxy.add" || cmd == "rule.add" {
                let mut id = self.next_id.borrow_mut();
                let out = *id;
                *id += 1;
                return Ok(vec![out.to_string()]);
            }
            Ok(vec![])
        }
    }

    struct BootStore {
        running: bool,
        saved: Option<String>,
    }

    impl LinuxBatchTransport for BootStore {
        fn rpc(&self, cmd: &str, args: &[&str]) -> Result<Vec<String>, String> {
            match (cmd, args) {
                ("hello", ["1"]) => Ok(vec!["1".into(), u8::from(self.running).to_string(), "0".into()]),
                ("store.list", []) => Ok(self.saved.iter().map(|_| "Default".into()).collect()),
                ("store.get", ["Default"]) => Ok(self.saved.iter().cloned().collect()),
                _ => panic!("Unexpected RPC during connection check: {cmd}"),
            }
        }
    }

    #[test]
    fn linux_only_syncs_when_stopped_and_empty_or_identical() {
        let local = ProfileSnapshot::empty("Default");
        let mut service = BootStore { running: false, saved: None };
        assert!(may_sync_linux_on_connect(&service, &local, "").unwrap());
        service.saved = Some(crate::profile_store::export_pbprofile_json(&local).unwrap());
        assert!(!may_sync_linux_on_connect(&service, &local, "").unwrap());
        assert!(!may_sync_linux_on_connect(&service, &local, "Other").unwrap());
        assert!(may_sync_linux_on_connect(&service, &local, "Default").unwrap());
        service.running = true; // Running but paused, despite enabled = 0.
        assert!(!may_sync_linux_on_connect(&service, &local, "Default").unwrap());
    }

    #[test]
    fn linux_rejects_different_or_unreadable_service_profiles_with_the_same_name() {
        let local = ProfileSnapshot::empty("Default");
        let mut other = local.clone();
        other.proxies.push(mk_proxy("other", "Proxy", "socks5", "127.0.0.1", 9000));
        let mut service = BootStore {
            running: false,
            saved: Some(crate::profile_store::export_pbprofile_json(&other).unwrap()),
        };
        assert!(!may_sync_linux_on_connect(&service, &local, "Default").unwrap());
        service.saved = Some("{".into());
        assert!(may_sync_linux_on_connect(&service, &local, "Default").is_err());
        service.saved = None;
        assert!(may_sync_linux_on_connect(&service, &local, "Default").is_err());
    }

    #[test]
    fn rejects_chain_with_missing_hop_before_any_rpc() {
        let p1 = mk_proxy("p1", "A", "socks5", "127.0.0.1", 1080);
        let chain = mk_chain("c1", "BrokenChain", vec!["p1", "missing_hop"]);
        let payload = SyncPayload {
            proxies: vec![p1, chain],
            default_proxy_id: Some("p1".into()),
            rules: vec![],
            dns_enabled: true,
            traffic_logging: true,
        };
        let mock = MockLinux::new();
        let err = apply_linux_batch(&mock, &payload).unwrap_err();
        assert!(err.contains("missing_hop"));
        assert!(mock.calls.borrow().is_empty());
    }

    #[test]
    fn rejects_nested_chain_and_short_chain_and_dangling_rule() {
        let p1 = mk_proxy("p1", "A", "socks5", "127.0.0.1", 1080);
        let p2 = mk_proxy("p2", "B", "http", "127.0.0.1", 8080);
        let c1 = mk_chain("c1", "C1", vec!["p1", "p2"]);
        let c_nested = mk_chain("c2", "C2", vec!["c1", "p2"]);
        assert!(validate_config(&[p1.clone(), p2.clone(), c1, c_nested], None, &[]).is_err());

        let c_short = mk_chain("c_short", "Short", vec!["p1"]);
        assert!(validate_config(&[p1.clone(), c_short], None, &[]).is_err());

        let bad_rule = mk_rule("r1", "Bad", "nonexistent", true);
        assert!(validate_config(&[p1], None, &[bad_rule]).unwrap_err().contains("nonexistent"));
    }

    #[test]
    fn first_sync_failure_never_sends_destructive_fallback() {
        let cand = SyncPayload {
            proxies: vec![
                mk_proxy("p1", "New1", "socks5", "127.0.0.1", 1080),
                mk_proxy("p2", "New2", "http", "127.0.0.1", 8080),
                mk_chain("c1", "NewChain", vec!["p1", "p2"]),
            ],
            default_proxy_id: Some("p1".into()),
            rules: vec![
                mk_rule("r1", "Rule1", "c1", true),
                mk_rule("r2", "Rule2", "p2", true),
            ],
            dns_enabled: false,
            traffic_logging: false,
        };
        let mock = MockLinux::new();
        mock.fail_nth("profile.replace", 1);
        assert!(apply_linux_batch(&mock, &cand).unwrap_err().contains("injected failure"));
        let calls = mock.calls.borrow();
        assert_eq!(calls.len(), 1);
        assert!(calls[0].starts_with("profile.replace("));
    }

    struct MockWin {
        log: RefCell<Vec<String>>,
        next_id: RefCell<u32>,
        live_proxies: RefCell<HashSet<u32>>,
        fail_add_proxy_at: Option<usize>,
        fail_add_rule_at: Option<usize>,
        fail_commit_tx: RefCell<bool>,
        fail_delete_ids: RefCell<HashSet<u32>>,
        traffic_logging: RefCell<Option<bool>>,
        add_proxy_count: RefCell<usize>,
        add_rule_count: RefCell<usize>,
    }

    impl MockWin {
        fn new() -> Self {
            Self {
                log: RefCell::new(Vec::new()),
                next_id: RefCell::new(100),
                live_proxies: RefCell::new(HashSet::new()),
                fail_add_proxy_at: None,
                fail_add_rule_at: None,
                fail_commit_tx: RefCell::new(false),
                fail_delete_ids: RefCell::new(HashSet::new()),
                traffic_logging: RefCell::new(None),
                add_proxy_count: RefCell::new(0),
                add_rule_count: RefCell::new(0),
            }
        }
    }

    impl WindowsPipeTransport for MockWin {
        fn add_proxy(&self, _t: u32, host: &str, _p: u16, _u: Option<&str>, _pw: Option<&str>, _sd: bool) -> Result<u32, String> {
            let mut c = self.add_proxy_count.borrow_mut();
            *c += 1;
            if self.fail_add_proxy_at == Some(*c) {
                return Err("pipe error on add_proxy".into());
            }
            let mut live = self.live_proxies.borrow_mut();
            if live.len() >= MAX_WINDOWS_PROXIES {
                return Err("engine proxy table full".into());
            }
            let mut id = self.next_id.borrow_mut();
            let out = *id;
            *id += 1;
            live.insert(out);
            self.log.borrow_mut().push(format!("add_proxy:{out}:{host}"));
            Ok(out)
        }
        fn delete_proxy(&self, id: u32) -> Result<(), String> {
            if self.fail_delete_ids.borrow().contains(&id) {
                self.log.borrow_mut().push(format!("del_proxy_fail:{id}"));
                return Err("busy".into());
            }
            let mut live = self.live_proxies.borrow_mut();
            if !live.remove(&id) {
                return Err(format!("unknown proxy {id}"));
            }
            self.log.borrow_mut().push(format!("del_proxy:{id}"));
            Ok(())
        }
        fn add_rule(&self, _p: &str, _h: &str, _pt: &str, _d: &str, _pr: u32, _a: u32, _cfg: u32, _lh: bool) -> Result<u32, String> {
            let mut c = self.add_rule_count.borrow_mut();
            *c += 1;
            if self.fail_add_rule_at == Some(*c) {
                return Err("pipe error on add_rule".into());
            }
            let mut id = self.next_id.borrow_mut();
            let out = *id;
            *id += 1;
            self.log.borrow_mut().push(format!("add_rule:{out}"));
            Ok(out)
        }
        fn disable_rule(&self, id: u32) -> Result<(), String> {
            self.log.borrow_mut().push(format!("disable_rule:{id}"));
            Ok(())
        }
        fn rule_transaction(&self, id: u32) -> Result<(), String> {
            if id == 2 && *self.fail_commit_tx.borrow() {
                self.log.borrow_mut().push("transaction_fail:2".into());
                return Err("commit failed".into());
            }
            self.log.borrow_mut().push(format!("transaction:{id}"));
            Ok(())
        }
        fn set_traffic_logging(&self, e: bool) -> Result<(), String> {
            *self.traffic_logging.borrow_mut() = Some(e);
            self.log.borrow_mut().push(format!("traffic_logging:{e}"));
            Ok(())
        }
    }

    #[test]
    fn windows_add_before_delete_and_rollback_on_rule_failure() {
        let current = WindowsAppliedState {
            proxy_ids: vec![1],
            proxy_map: HashMap::from([("old".to_string(), 1)]),
            proxy_defs: HashMap::new(),
            deferred_delete_ids: Vec::new(),
            traffic_logging: Some(false),
            rule_ids: vec![10],
        };
        let cand = SyncPayload {
            proxies: vec![mk_proxy("p1", "New", "socks5", "127.0.0.1", 1080)],
            default_proxy_id: Some("p1".into()),
            rules: vec![
                mk_rule("r1", "R1", "p1", true),
                mk_rule("r2", "R2", "p1", true),
            ],
            dns_enabled: true,
            traffic_logging: true,
        };
        let mut mock = MockWin::new();
        mock.live_proxies.borrow_mut().insert(1);
        *mock.traffic_logging.borrow_mut() = Some(false);
        mock.fail_add_rule_at = Some(2);
        let err = apply_windows_atomic(&mock, &cand, &current).unwrap_err();
        assert!(err.contains("Rolled back"));
        let log = mock.log.borrow();
        // Old rule 10 and old proxy 1 must NEVER be deleted on failure
        assert!(!log.iter().any(|l| l == "del_rule:10" || l == "del_proxy:1"));
        assert!(mock.live_proxies.borrow().contains(&1));
        assert_eq!(mock.live_proxies.borrow().len(), 1);
        assert_eq!(*mock.traffic_logging.borrow(), Some(false));
        // New rule 101 and new proxy 100 MUST be rolled back
        assert!(log.iter().any(|l| l == "transaction:3"));
        assert!(!log.iter().any(|l| l == "transaction:2"));
        assert!(log.iter().any(|l| l == "del_proxy:100"));
    }

    #[test]
    fn windows_atomic_switch_adds_new_before_deleting_old() {
        let current = WindowsAppliedState {
            proxy_ids: vec![1],
            proxy_map: HashMap::from([("old".to_string(), 1)]),
            proxy_defs: HashMap::new(),
            deferred_delete_ids: Vec::new(),
            traffic_logging: Some(false),
            rule_ids: vec![10],
        };
        let cand = SyncPayload {
            proxies: vec![mk_proxy("p1", "New", "socks5", "127.0.0.1", 1080)],
            default_proxy_id: Some("p1".into()),
            rules: vec![mk_rule("r1", "R1", "p1", false)],
            dns_enabled: true,
            traffic_logging: true,
        };
        let mock = MockWin::new();
        mock.live_proxies.borrow_mut().insert(1);
        let next = apply_windows_atomic(&mock, &cand, &current).unwrap();
        assert_eq!(next.proxy_ids.len(), 1);
        assert_eq!(next.rule_ids.len(), 1);
        assert_eq!(*mock.traffic_logging.borrow(), Some(true));
        let log = mock.log.borrow();
        let add_rule_pos = log.iter().position(|l| l.starts_with("add_rule:")).unwrap();
        let commit = log.iter().position(|l| l == "transaction:2").unwrap();
        let logging = log.iter().position(|l| l == "traffic_logging:true").unwrap();
        let cleanup = log.iter().position(|l| l == "del_proxy:1").unwrap();
        assert!(add_rule_pos < commit && commit < logging && logging < cleanup);
    }

    #[test]
    fn windows_reuse_and_capacity_16_17_32_overlap_and_rollback() {
        let make_proxies = |n: usize, start_port: u16| -> Vec<ProxyConfig> {
            (0..n)
                .map(|i| mk_proxy(&format!("p{i}"), &format!("P{i}"), "socks5", "127.0.0.1", start_port + i as u16))
                .collect()
        };

        // 16 -> 16 unchanged (0 adds)
        let p16 = make_proxies(16, 2000);
        let mock = MockWin::new();
        let s16 = apply_windows_atomic(&mock, &SyncPayload { proxies: p16.clone(), default_proxy_id: Some("p0".into()), rules: vec![mk_rule("r1", "R1", "p0", true)], dns_enabled: true, traffic_logging: true }, &WindowsAppliedState::default()).unwrap();
        assert_eq!(s16.proxy_ids.len(), 16);
        let s16_again = apply_windows_atomic(&mock, &SyncPayload { proxies: p16, default_proxy_id: Some("p0".into()), rules: vec![mk_rule("r2", "R2", "p0", true)], dns_enabled: true, traffic_logging: true }, &s16).unwrap();
        assert_eq!(s16_again.proxy_ids, s16.proxy_ids);

        // 17 -> 17 unchanged (previously failed against MAX_PROXY_CONFIGS=32!)
        let p17 = make_proxies(17, 3000);
        let mock17 = MockWin::new();
        let s17 = apply_windows_atomic(&mock17, &SyncPayload { proxies: p17.clone(), default_proxy_id: Some("p0".into()), rules: vec![], dns_enabled: true, traffic_logging: true }, &WindowsAppliedState::default()).unwrap();
        assert_eq!(s17.proxy_ids.len(), 17);
        mock17.log.borrow_mut().clear();
        let s17_rule_update = apply_windows_atomic(&mock17, &SyncPayload { proxies: p17, default_proxy_id: Some("p0".into()), rules: vec![mk_rule("r1", "R1", "p16", true)], dns_enabled: true, traffic_logging: true }, &s17).unwrap();
        assert_eq!(s17_rule_update.proxy_ids.len(), 17);
        assert!(!mock17.log.borrow().iter().any(|l| l.starts_with("add_proxy:") || l.starts_with("del_proxy:")));

        // 32 -> 32 unchanged (0 adds)
        let p32 = make_proxies(32, 4000);
        let mock32 = MockWin::new();
        let s32 = apply_windows_atomic(&mock32, &SyncPayload { proxies: p32.clone(), default_proxy_id: Some("p0".into()), rules: vec![], dns_enabled: true, traffic_logging: true }, &WindowsAppliedState::default()).unwrap();
        mock32.log.borrow_mut().clear();
        let s32_2 = apply_windows_atomic(&mock32, &SyncPayload { proxies: p32.clone(), default_proxy_id: Some("p1".into()), rules: vec![mk_rule("r1", "R1", "p31", true)], dns_enabled: true, traffic_logging: true }, &s32).unwrap();
        assert_eq!(s32_2.proxy_ids.len(), 32);
        assert!(!mock32.log.borrow().iter().any(|l| l.starts_with("add_proxy:") || l.starts_with("del_proxy:")));

        // 32 -> 32 with 1 changed slot MUST fail pre-check cleanly before opening transaction
        let mut p32_edit = p32;
        p32_edit[0].port = 9999;
        mock32.log.borrow_mut().clear();
        let err = apply_windows_atomic(&mock32, &SyncPayload { proxies: p32_edit, default_proxy_id: Some("p0".into()), rules: vec![], dns_enabled: true, traffic_logging: true }, &s32_2).unwrap_err();
        assert!(err.contains("exceeding the Windows service limit of 32"));
        assert!(mock32.log.borrow().is_empty());

        // Partial overlap on SAME MockWin instance (monotonic IDs, no 100..119 collision):
        // 20 existing (100..119), keep 12 + add 8 = 28 peak <= 32; rollback must delete only the 8 new IDs and keep all 20 old IDs.
        let mut p20 = make_proxies(20, 5000);
        let mut mock20 = MockWin::new();
        let s20 = apply_windows_atomic(&mock20, &SyncPayload { proxies: p20.clone(), default_proxy_id: Some("p0".into()), rules: vec![], dns_enabled: true, traffic_logging: true }, &WindowsAppliedState::default()).unwrap();
        let original_20: HashSet<u32> = s20.proxy_ids.iter().copied().collect();
        assert_eq!(*mock20.live_proxies.borrow(), original_20);
        for i in 12..20 { p20[i].port = 6000 + i as u16; }
        mock20.log.borrow_mut().clear();
        mock20.fail_add_rule_at = Some(1);
        let err_rb = apply_windows_atomic(&mock20, &SyncPayload { proxies: p20, default_proxy_id: Some("p0".into()), rules: vec![mk_rule("r1", "R1", "p0", true)], dns_enabled: true, traffic_logging: true }, &s20).unwrap_err();
        assert!(err_rb.contains("Rolled back"));
        assert_eq!(*mock20.live_proxies.borrow(), original_20);
        assert_eq!(mock20.log.borrow().iter().filter(|l| l.starts_with("del_proxy:")).count(), 8);
    }

    #[test]
    fn windows_commit_failure_preserves_logging_and_deferred_delete_reclaims_capacity() {
        let p32: Vec<ProxyConfig> = (0..32)
            .map(|i| mk_proxy(&format!("p{i}"), &format!("P{i}"), "socks5", "127.0.0.1", 7000 + i as u16))
            .collect();
        let mock = MockWin::new();
        let s0 = apply_windows_atomic(&mock, &SyncPayload {
            proxies: vec![p32[0].clone()],
            default_proxy_id: Some("p0".into()),
            rules: vec![],
            dns_enabled: true,
            traffic_logging: false,
        }, &WindowsAppliedState::default()).unwrap();
        let old_id = s0.proxy_ids[0];
        assert_eq!(*mock.traffic_logging.borrow(), Some(false));

        // Commit failure must NOT flip traffic_logging to true and must roll back added proxy.
        *mock.fail_commit_tx.borrow_mut() = true;
        let err = apply_windows_atomic(&mock, &SyncPayload {
            proxies: vec![p32[1].clone()],
            default_proxy_id: Some("p1".into()),
            rules: vec![],
            dns_enabled: true,
            traffic_logging: true,
        }, &s0).unwrap_err();
        assert!(err.contains("Rolled back"));
        assert_eq!(*mock.traffic_logging.borrow(), Some(false));
        assert_eq!(mock.live_proxies.borrow().len(), 1);
        assert!(mock.live_proxies.borrow().contains(&old_id));

        // Deferred delete failure keeps ID tracked, then succeeding next sync reclaims the slot.
        *mock.fail_commit_tx.borrow_mut() = false;
        mock.fail_delete_ids.borrow_mut().insert(old_id);
        let s1 = apply_windows_atomic(&mock, &SyncPayload {
            proxies: vec![p32[1].clone()],
            default_proxy_id: Some("p1".into()),
            rules: vec![],
            dns_enabled: true,
            traffic_logging: true,
        }, &s0).unwrap();
        assert!(s1.deferred_delete_ids.contains(&old_id));
        assert!(mock.live_proxies.borrow().contains(&old_id));

        // Unblock deletion; applying all 32 new proxies (31 new + 1 reused) succeeds after reclaiming old_id!
        mock.fail_delete_ids.borrow_mut().clear();
        let s2 = apply_windows_atomic(&mock, &SyncPayload {
            proxies: p32.clone(),
            default_proxy_id: Some("p1".into()),
            rules: vec![],
            dns_enabled: true,
            traffic_logging: true,
        }, &s1).unwrap();
        assert!(s2.deferred_delete_ids.is_empty());
        assert_eq!(s2.proxy_ids.len(), 32);
        assert_eq!(mock.live_proxies.borrow().len(), 32);
        assert!(!mock.live_proxies.borrow().contains(&old_id));
    }

    #[test]
    fn shared_chain_validation_cases_from_json() {
        #[derive(serde::Deserialize)]
        struct Case {
            id: String,
            proxies: Vec<String>,
            hops: Vec<String>,
            #[serde(rename = "expectValid")]
            expect_valid: bool,
        }
        #[derive(serde::Deserialize)]
        struct Suite {
            #[serde(rename = "chainValidationCases")]
            cases: Vec<Case>,
        }
        let suite: Suite = serde_json::from_str(include_str!("../../tests/shared_rule_cases.json")).unwrap();
        assert!(!suite.cases.is_empty());
        for Case { id, proxies: proxy_ids, hops, expect_valid } in suite.cases {
            let plain_ids: Vec<String> = proxy_ids
                .iter()
                .filter(|p| !p.to_ascii_lowercase().starts_with("chain"))
                .cloned()
                .collect();
            let mut proxies: Vec<ProxyConfig> = proxy_ids
                .iter()
                .enumerate()
                .map(|(idx, pid)| {
                    if pid.to_ascii_lowercase().starts_with("chain") {
                        let mut c = mk_proxy(pid, pid, "chain", "", 0);
                        c.chain = Some(plain_ids.iter().take(2).cloned().collect());
                        c
                    } else {
                        mk_proxy(pid, pid, "socks5", "127.0.0.1", 1080 + idx as u16)
                    }
                })
                .collect();
            let mut cand = mk_proxy("candidate_chain", "Candidate", "chain", "", 0);
            cand.chain = Some(hops);
            proxies.push(cand);

            let res = validate_config(&proxies, None, &[]);
            assert_eq!(res.is_ok(), expect_valid, "shared chain case '{id}' got {res:?}");
        }
    }
}
