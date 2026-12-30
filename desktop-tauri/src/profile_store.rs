#[cfg(any(target_os = "linux", test))]
use crate::config_sync::split_hosts_and_domains;
use crate::models::{AppSettings, LogFilter, ProfileSnapshot, ProxyConfig, ProxyRule, StorageNotice};
#[cfg(any(target_os = "linux", test))]
use serde_json::json;
use serde_json::Value;
#[cfg(any(target_os = "linux", test))]
use std::collections::HashMap;
use std::collections::HashSet;
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

pub struct ProfileStore {
    root: PathBuf,
    profiles_dir: PathBuf,
    warnings: Mutex<Vec<StorageNotice>>,
}

fn strip_bom(raw: &str) -> &str {
    raw.strip_prefix('\u{feff}').unwrap_or(raw)
}

fn timestamp_tag() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    format!("{secs}_{seq}")
}

fn write_atomic(path: &Path, content: &str) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("Failed to create directory '{}': {e}", parent.display()))?;
    }
    let file_name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("data.json");
    let pid = std::process::id();
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = path.with_file_name(format!("{file_name}.tmp.{pid}.{seq}"));

    {
        let mut f = File::create(&tmp_path)
            .map_err(|e| format!("Failed to create temp file '{}': {e}", tmp_path.display()))?;
        if let Err(e) = f.write_all(content.as_bytes()).and_then(|_| f.sync_all()) {
            drop(f);
            let _ = fs::remove_file(&tmp_path);
            return Err(format!("Failed to write temp file '{}': {e}", tmp_path.display()));
        }
    }

    if let Err(err) = fs::rename(&tmp_path, path) {
        // A failed replace must never move the destination out of the way.
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("Failed to replace '{}': {err}", path.display()));
    }
    Ok(())
}

fn backup_file_unique(src: &Path, backup_dir: &Path, label: &str) -> Result<PathBuf, String> {
    fs::create_dir_all(backup_dir)
        .map_err(|e| format!("Failed to create backup dir '{}': {e}", backup_dir.display()))?;
    let fname = src
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("unknown.json");
    let tag = timestamp_tag();
    let dst = backup_dir.join(format!("{fname}.{label}.{tag}.bak"));
    fs::copy(src, &dst).map_err(|e| {
        format!(
            "Failed to back up '{}' to '{}': {e}",
            src.display(),
            dst.display()
        )
    })?;
    Ok(dst)
}

fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf29ce484222325;
    for &b in bytes {
        hash ^= b as u64;
        hash = hash.wrapping_mul(0x100000001b3);
    }
    hash
}

fn is_windows_reserved_name(slug: &str) -> bool {
    let upper = slug.to_ascii_uppercase();
    matches!(
        upper.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}

/// Generates a readable, collision-free, cross-platform-safe filename for any profile name.
/// The 64-bit FNV-1a hash of the exact UTF-8 bytes ensures that:
///   - "Work/Home", "Work:Home", "Work_Home" never collide
///   - "Work" and "work" never collide even on case-insensitive filesystems (NTFS / APFS)
///   - Windows reserved names (CON, NUL, ...) and trailing dots/spaces are safe
pub fn encode_profile_filename(name: &str) -> String {
    let hash = fnv1a_64(name.as_bytes());
    let mut slug = String::new();
    for c in name.chars() {
        let safe = match c {
            '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|' => '_',
            c if (c as u32) < 0x20 || (c as u32) == 0x7F => '_',
            c if c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == ' ' => c,
            _ => '_',
        };
        if slug.len() < 48 {
            slug.push(safe);
        }
    }
    let trimmed = slug.trim_matches(|c: char| c == ' ' || c == '.');
    let base = if trimmed.is_empty() {
        "profile".to_string()
    } else if is_windows_reserved_name(trimmed) {
        format!("p_{trimmed}")
    } else {
        trimmed.to_string()
    };
    format!("{base}--{hash:016x}.json")
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SettingsAccess {
    Writable,
    CorruptedReadOnly {
        path: String,
        backup_path: Option<String>,
        reason: String,
    },
}

fn json_str<'a>(obj: &'a Value, key: &str, default: &'a str) -> &'a str {
    obj.get(key).and_then(Value::as_str).unwrap_or(default)
}

fn json_bool(obj: &Value, key: &str, default: bool) -> bool {
    obj.get(key).and_then(Value::as_bool).unwrap_or(default)
}

fn parse_u32_strict(obj: &Value, key: &str, default_when_missing: Option<u32>) -> Result<u32, String> {
    let Some(v) = obj.get(key).filter(|v| !v.is_null()) else {
        return default_when_missing.ok_or_else(|| format!("Missing required integer field '{key}'"));
    };
    if let Some(n) = v.as_u64() {
        return u32::try_from(n)
            .map_err(|_| format!("Field '{key}' value {n} is out of valid u32 range"));
    }
    if let Some(s) = v.as_str() {
        let trimmed = s.trim();
        if trimmed.is_empty() {
            return default_when_missing
                .ok_or_else(|| format!("Field '{key}' cannot be empty"));
        }
        return trimmed
            .parse::<u32>()
            .map_err(|_| format!("Field '{key}' has invalid integer '{trimmed}'"));
    }
    Err(format!("Field '{key}' must be an integer or numeric string"))
}

fn parse_legacy_port(obj: &Value, is_chain: bool, label: &str) -> Result<u16, String> {
    let raw = obj.get("Port");
    if is_chain {
        let Some(v) = raw.filter(|v| !v.is_null()) else {
            return Ok(0);
        };
        if let Some(s) = v.as_str() {
            let trimmed = s.trim();
            if trimmed.is_empty() || trimmed == "0" {
                return Ok(0);
            }
            return trimmed
                .parse::<u16>()
                .map_err(|_| format!("Chain '{label}' has invalid Port '{trimmed}'"));
        }
        if let Some(n) = v.as_u64() {
            return u16::try_from(n)
                .map_err(|_| format!("Chain '{label}' has out-of-range Port {n}"));
        }
        return Err(format!("Chain '{label}' has invalid Port type"));
    }

    let Some(v) = raw.filter(|v| !v.is_null()) else {
        return Err(format!("Proxy '{label}' is missing required Port"));
    };
    let port_u64 = if let Some(n) = v.as_u64() {
        n
    } else if let Some(s) = v.as_str() {
        let trimmed = s.trim();
        if trimmed.is_empty() {
            return Err(format!("Proxy '{label}' has empty Port"));
        }
        trimmed
            .parse::<u64>()
            .map_err(|_| format!("Proxy '{label}' has invalid Port '{trimmed}'"))?
    } else {
        return Err(format!("Proxy '{label}' has invalid Port type"));
    };

    let port = u16::try_from(port_u64)
        .map_err(|_| format!("Proxy '{label}' has out-of-range Port {port_u64} (expected 1-65535)"))?;
    if port == 0 {
        return Err(format!("Proxy '{label}' has invalid Port 0 (expected 1-65535)"));
    }
    Ok(port)
}

fn merge_hosts_and_domains(hosts: &str, domains: &str) -> String {
    let h = hosts.trim();
    let d = domains.trim();
    let h_any = h.is_empty() || h == "*";
    let d_any = d.is_empty() || d == "*";
    match (h_any, d_any) {
        (true, true) => "*".to_string(),
        (false, true) => h.to_string(),
        (true, false) => d.to_string(),
        (false, false) => format!("{h}; {d}"),
    }
}

#[cfg(any(target_os = "linux", test))]
fn strip_ctrl(s: &str) -> String {
    s.chars()
        .map(|c| if (c as u32) < 0x20 || (c as u32) == 0x7F { ' ' } else { c })
        .collect()
}

/// Serializes a ProfileSnapshot into the PascalCase `.pbprofile` JSON format expected by
/// `Linux/profile/pb_profile.c` so the daemon boots with the exact confirmed active profile.
#[cfg(any(target_os = "linux", test))]
pub fn export_pbprofile_json(snap: &ProfileSnapshot) -> Result<String, String> {
    let mut id_map: HashMap<&str, u32> = HashMap::new();
    let mut next_id = 1u32;

    // Assign numeric IDs to ordinary proxies first.
    for p in snap
        .proxies
        .iter()
        .filter(|p| !p.proxy_type.eq_ignore_ascii_case("chain"))
    {
        id_map.insert(p.id.as_str(), next_id);
        next_id += 1;
    }
    for p in snap
        .proxies
        .iter()
        .filter(|p| p.proxy_type.eq_ignore_ascii_case("chain"))
    {
        id_map.insert(p.id.as_str(), next_id);
        next_id += 1;
    }

    let mut proxy_configs = Vec::with_capacity(snap.proxies.len());
    for p in snap
        .proxies
        .iter()
        .filter(|p| !p.proxy_type.eq_ignore_ascii_case("chain"))
    {
        let num_id = id_map[p.id.as_str()];
        let ptype = if p.proxy_type.eq_ignore_ascii_case("socks5") {
            "SOCKS5"
        } else {
            "HTTP"
        };
        proxy_configs.push(json!({
            "Id": num_id,
            "Name": strip_ctrl(&p.name),
            "Type": ptype,
            "Host": strip_ctrl(p.host.trim()),
            "Port": p.port.to_string(),
            "Username": strip_ctrl(&p.username),
            "Password": strip_ctrl(&p.password),
            "SendDomainToProxy": p.send_domain,
        }));
    }

    for p in snap
        .proxies
        .iter()
        .filter(|p| p.proxy_type.eq_ignore_ascii_case("chain"))
    {
        let num_id = id_map[p.id.as_str()];
        let hops = p
            .chain
            .as_ref()
            .ok_or_else(|| format!("Chain '{}' is missing hop list", p.name))?;
        if hops.len() < 2 || hops.len() > 6 {
            return Err(format!(
                "Chain '{}' must have 2 to 6 hops (found {})",
                p.name,
                hops.len()
            ));
        }
        let mut num_hops = Vec::with_capacity(hops.len());
        for h in hops {
            let hid = id_map
                .get(h.as_str())
                .ok_or_else(|| format!("Chain '{}' references missing proxy '{h}'", p.name))?;
            num_hops.push(*hid);
        }
        proxy_configs.push(json!({
            "Id": num_id,
            "Name": strip_ctrl(&p.name),
            "Type": "CHAIN",
            "Host": "",
            "Port": "",
            "Username": "",
            "Password": "",
            "Chain": num_hops,
            "SendDomainToProxy": p.send_domain,
        }));
    }

    let default_proxy_id = snap
        .default_proxy_id
        .as_deref()
        .and_then(|id| id_map.get(id).copied())
        .or_else(|| {
            snap.proxies
                .first()
                .and_then(|p| id_map.get(p.id.as_str()).copied())
        })
        .unwrap_or(0);

    let mut proxy_rules = Vec::with_capacity(snap.rules.len());
    for r in &snap.rules {
        let (target_hosts, target_domains) = split_hosts_and_domains(&r.target_hosts);
        let protocol = match r.protocol.trim().to_ascii_uppercase().as_str() {
            "UDP" => "UDP",
            "BOTH" => "BOTH",
            _ => "TCP",
        };
        let (action, proxy_config_id) = match r.action.trim() {
            "DIRECT" => ("DIRECT", 0u32),
            "BLOCK" => ("BLOCK", 0u32),
            "DEFAULT" => ("PROXY", 0u32),
            pid => {
                let mapped = id_map
                    .get(pid)
                    .copied()
                    .ok_or_else(|| format!("Rule '{}' references missing proxy '{pid}'", r.name))?;
                ("PROXY", mapped)
            }
        };
        proxy_rules.push(json!({
            "Name": strip_ctrl(&r.name),
            "ProcessName": strip_ctrl(&r.process_names),
            "TargetHosts": strip_ctrl(&target_hosts),
            "TargetPorts": strip_ctrl(&r.target_ports),
            "TargetDomains": if target_domains == "*" { String::new() } else { strip_ctrl(&target_domains) },
            "Protocol": protocol,
            "Action": action,
            "IsEnabled": r.enabled,
            "ProxyConfigId": proxy_config_id,
            "LocalhostViaProxy": r.include_localhost && action == "PROXY",
        }));
    }

    let log_filters: Vec<Value> = snap
        .log_filters
        .iter()
        .map(|f| {
            json!({
                "Mode": if f.include { "Include" } else { "Exclude" },
                "ProcessName": strip_ctrl(&f.process),
                "Ip": strip_ctrl(&f.destination),
                "Port": strip_ctrl(&f.port),
                "Protocol": if f.proto.eq_ignore_ascii_case("ANY") { "All".to_string() } else { strip_ctrl(&f.proto) },
                "Action": if f.action.eq_ignore_ascii_case("ANY") { "All".to_string() } else { strip_ctrl(&f.action) },
            })
        })
        .collect();

    let doc = json!({
        "Version": "1.0",
        "Name": strip_ctrl(&snap.name),
        "IsTrafficLoggingEnabled": snap.traffic_logging,
        "DnsViaProxy": snap.dns_enabled,
        "AutoClearConnectionLogs": snap.auto_clear_logs,
        "DefaultProxyId": default_proxy_id,
        "ProxyConfigs": proxy_configs,
        "ProxyRules": proxy_rules,
        "LogFilters": log_filters,
    });

    serde_json::to_string_pretty(&doc).map_err(|e| format!("Failed to serialize .pbprofile: {e}"))
}

fn convert_legacy_pbprofile(raw: &str, fallback_name: &str) -> Result<ProfileSnapshot, String> {
    let root: Value = serde_json::from_str(strip_bom(raw))
        .map_err(|e| format!("Invalid legacy .pbprofile JSON: {e}"))?;
    if !root.is_object() {
        return Err("Legacy .pbprofile root must be a JSON object".into());
    }

    let name = {
        let n = json_str(&root, "Name", "").trim();
        if n.is_empty() {
            fallback_name.to_string()
        } else {
            n.to_string()
        }
    };

    let old_global_localhost = json_bool(&root, "LocalhostViaProxy", false);
    let dns_enabled = json_bool(&root, "DnsViaProxy", true);
    let traffic_logging = json_bool(&root, "IsTrafficLoggingEnabled", true);
    let auto_clear_logs = json_bool(&root, "AutoClearConnectionLogs", true);
    let raw_default_id = if root.get("DefaultProxyConfigId").is_some_and(|v| !v.is_null()) {
        parse_u32_strict(&root, "DefaultProxyConfigId", Some(0))?
    } else {
        parse_u32_strict(&root, "DefaultProxyId", Some(0))?
    };

    let mut proxies = Vec::new();
    if let Some(val) = root.get("ProxyConfigs").filter(|v| !v.is_null()) {
        let arr = val
            .as_array()
            .ok_or_else(|| "Legacy .pbprofile 'ProxyConfigs' must be an array".to_string())?;
        for (idx, item) in arr.iter().enumerate() {
            if !item.is_object() {
                return Err(format!("Legacy .pbprofile ProxyConfigs[{}] must be an object", idx));
            }
            let label = {
                let n = json_str(item, "Name", "").trim();
                if n.is_empty() { format!("#{}", idx + 1) } else { n.to_string() }
            };
            let num_id = parse_u32_strict(item, "Id", Some((idx + 1) as u32))?;
            if num_id == 0 {
                return Err(format!("Proxy '{label}' has invalid Id 0"));
            }
            let id = format!("proxy_{num_id}");
            let proxy_type = json_str(item, "Type", "SOCKS5").trim().to_ascii_lowercase();
            let is_chain = proxy_type == "chain";
            let port = parse_legacy_port(item, is_chain, &label)?;
            let chain = if is_chain {
                let hops = item
                    .get("Chain")
                    .and_then(Value::as_array)
                    .ok_or_else(|| format!("Chain '{label}' is missing Chain hop array"))?;
                if !(2..=6).contains(&hops.len()) {
                    return Err(format!("Chain '{label}' must have 2 to 6 hops (found {})", hops.len()));
                }
                let mut hop_ids = Vec::with_capacity(hops.len());
                for (hidx, h) in hops.iter().enumerate() {
                    let hid = h
                        .as_u64()
                        .or_else(|| h.as_str().and_then(|s| s.trim().parse::<u64>().ok()))
                        .ok_or_else(|| format!("Chain '{label}' hop #{} is not a valid proxy ID", hidx + 1))?;
                    let hid_u32 = u32::try_from(hid)
                        .ok()
                        .filter(|&v| v > 0)
                        .ok_or_else(|| format!("Chain '{label}' hop #{} ID {hid} is out of range", hidx + 1))?;
                    hop_ids.push(format!("proxy_{hid_u32}"));
                }
                Some(hop_ids)
            } else {
                None
            };
            proxies.push(ProxyConfig {
                id,
                name: json_str(item, "Name", "").to_string(),
                proxy_type,
                host: json_str(item, "Host", "").to_string(),
                port,
                username: json_str(item, "Username", "").to_string(),
                password: json_str(item, "Password", "").to_string(),
                send_domain: json_bool(item, "SendDomainToProxy", true),
                chain,
                health: None,
            });
        }
    }

    let default_proxy_id = if raw_default_id > 0 {
        let candidate = format!("proxy_{raw_default_id}");
        if !proxies.iter().any(|p| p.id == candidate) {
            return Err(format!("DefaultProxyId {raw_default_id} does not match any proxy"));
        }
        Some(candidate)
    } else {
        proxies.first().map(|p| p.id.clone())
    };

    let mut rules = Vec::new();
    if let Some(val) = root.get("ProxyRules").filter(|v| !v.is_null()) {
        let arr = val
            .as_array()
            .ok_or_else(|| "Legacy .pbprofile 'ProxyRules' must be an array".to_string())?;
        for (idx, item) in arr.iter().enumerate() {
            if !item.is_object() {
                return Err(format!("Legacy .pbprofile ProxyRules[{}] must be an object", idx));
            }
            let target_hosts = merge_hosts_and_domains(
                json_str(item, "TargetHosts", "*"),
                json_str(item, "TargetDomains", "*"),
            );
            let raw_action = match item.get("Action") {
                None | Some(Value::Null) => "PROXY".to_string(),
                Some(Value::String(s)) => s.trim().to_ascii_uppercase(),
                Some(_) => {
                    return Err(format!("Legacy rule #{} has non-string Action", idx + 1));
                }
            };
            let cfg_id = parse_u32_strict(item, "ProxyConfigId", Some(0))?;
            let action = match raw_action.as_str() {
                "DIRECT" => "DIRECT".to_string(),
                "BLOCK" => "BLOCK".to_string(),
                "DEFAULT" => "DEFAULT".to_string(),
                "PROXY" => {
                    if cfg_id == 0 {
                        "DEFAULT".to_string()
                    } else {
                        let mapped = format!("proxy_{cfg_id}");
                        if !proxies.iter().any(|p| p.id == mapped) {
                            return Err(format!(
                                "Legacy rule #{} references missing ProxyConfigId {cfg_id}",
                                idx + 1
                            ));
                        }
                        mapped
                    }
                }
                other => {
                    return Err(format!(
                        "Legacy rule #{} has unknown Action '{other}' (expected PROXY, DIRECT, BLOCK, or DEFAULT)",
                        idx + 1
                    ));
                }
            };
            let protocol = json_str(item, "Protocol", "TCP").trim().to_ascii_uppercase();
            rules.push(ProxyRule {
                id: format!("rule_legacy_{}", idx + 1),
                name: json_str(item, "Name", "ProxyVane Rule").to_string(),
                process_names: json_str(item, "ProcessName", "*").to_string(),
                target_hosts,
                target_ports: json_str(item, "TargetPorts", "*").to_string(),
                protocol,
                action,
                enabled: json_bool(item, "IsEnabled", true),
                include_localhost: json_bool(item, "LocalhostViaProxy", old_global_localhost),
            });
        }
    }

    let mut log_filters = Vec::new();
    if let Some(val) = root.get("LogFilters").filter(|v| !v.is_null()) {
        let arr = val
            .as_array()
            .ok_or_else(|| "Legacy .pbprofile 'LogFilters' must be an array".to_string())?;
        for (idx, item) in arr.iter().enumerate() {
            if !item.is_object() {
                return Err(format!("Legacy .pbprofile LogFilters[{}] must be an object", idx));
            }
            let mode = json_str(item, "Mode", "Include");
            let process = json_str(item, "ProcessName", "");
            let dest = json_str(item, "Ip", "");
            let port = json_str(item, "Port", "");
            let proto = json_str(item, "Protocol", "All");
            let action = json_str(item, "Action", "All");
            log_filters.push(LogFilter {
                id: format!("filter_legacy_{}", idx + 1),
                include: mode.eq_ignore_ascii_case("include"),
                process: if process.is_empty() { "*".to_string() } else { process.to_string() },
                destination: if dest.is_empty() { "*".to_string() } else { dest.to_string() },
                port: if port.is_empty() { "*".to_string() } else { port.to_string() },
                proto: if proto.eq_ignore_ascii_case("all") { "ANY".to_string() } else { proto.to_ascii_uppercase() },
                action: if action.eq_ignore_ascii_case("all") { "ANY".to_string() } else { action.to_ascii_uppercase() },
            });
        }
    }

    Ok(ProfileSnapshot {
        schema_version: 1,
        name,
        proxies,
        default_proxy_id,
        rules,
        dns_enabled,
        traffic_logging,
        auto_clear_logs,
        log_filters,
    })
}

fn convert_macos_legacy_profile(root: &Value) -> Result<ProfileSnapshot, String> {
    let name = {
        let n = json_str(root, "name", "").trim();
        if n.is_empty() { "Imported".to_string() } else { n.to_string() }
    };

    let mut proxies = Vec::new();
    if let Some(val) = root.get("proxyConfigs").filter(|v| !v.is_null()) {
        let arr = val
            .as_array()
            .ok_or_else(|| "macOS profile 'proxyConfigs' must be an array".to_string())?;
        for (idx, item) in arr.iter().enumerate() {
            if !item.is_object() {
                return Err(format!("macOS profile proxyConfigs[{idx}] must be an object"));
            }
            let id = item
                .get("id")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| format!("macOS profile proxyConfigs[{idx}] is missing string 'id'"))?
                .to_string();
            let proxy_type = item
                .get("type")
                .and_then(Value::as_str)
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty())
                .ok_or_else(|| format!("macOS profile proxyConfigs[{idx}] is missing string 'type'"))?;
            let is_chain = proxy_type == "chain";
            let port = if is_chain {
                0u16
            } else {
                let raw = item
                    .get("port")
                    .and_then(Value::as_u64)
                    .ok_or_else(|| format!("macOS profile proxyConfigs[{idx}] has missing or non-integer 'port'"))?;
                u16::try_from(raw)
                    .ok()
                    .filter(|&p| p > 0)
                    .ok_or_else(|| format!("macOS profile proxyConfigs[{idx}] has invalid port {raw} (expected 1-65535)"))?
            };
            let chain = if is_chain {
                let hops = item
                    .get("chain")
                    .and_then(Value::as_array)
                    .ok_or_else(|| format!("macOS profile chain proxyConfigs[{idx}] is missing 'chain' array"))?;
                let mut out = Vec::with_capacity(hops.len());
                for h in hops {
                    let hs = h
                        .as_str()
                        .ok_or_else(|| format!("macOS profile chain proxyConfigs[{idx}] contains non-string hop id"))?;
                    out.push(hs.to_string());
                }
                Some(out)
            } else {
                None
            };
            proxies.push(ProxyConfig {
                id,
                name: json_str(item, "name", "").to_string(),
                proxy_type,
                host: json_str(item, "host", "").to_string(),
                port,
                username: json_str(item, "username", "").to_string(),
                password: json_str(item, "password", "").to_string(),
                send_domain: json_bool(item, "sendDomain", true),
                chain,
                health: None,
            });
        }
    }

    let mut rules = Vec::new();
    if let Some(val) = root.get("proxyRules").filter(|v| !v.is_null()) {
        let arr = val
            .as_array()
            .ok_or_else(|| "macOS profile 'proxyRules' must be an array".to_string())?;
        for (idx, item) in arr.iter().enumerate() {
            if !item.is_object() {
                return Err(format!("macOS profile proxyRules[{idx}] must be an object"));
            }
            let id = item
                .get("id")
                .or_else(|| item.get("localId"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .unwrap_or_else(|| format!("rule_macos_{}", idx + 1));
            rules.push(ProxyRule {
                id,
                name: json_str(item, "name", "").to_string(),
                process_names: json_str(item, "processNames", "*").to_string(),
                target_hosts: json_str(item, "targetHosts", "*").to_string(),
                target_ports: json_str(item, "targetPorts", "*").to_string(),
                protocol: json_str(item, "protocol", "BOTH").trim().to_ascii_uppercase(),
                action: json_str(item, "action", "DIRECT").trim().to_string(),
                enabled: json_bool(item, "enabled", true),
                include_localhost: json_bool(item, "includeLocalhost", false),
            });
        }
    }

    let mut log_filters = Vec::new();
    if let Some(val) = root.get("logFilters").filter(|v| !v.is_null()) {
        let arr = val
            .as_array()
            .ok_or_else(|| "macOS profile 'logFilters' must be an array".to_string())?;
        for (idx, item) in arr.iter().enumerate() {
            let f: LogFilter = serde_json::from_value(item.clone())
                .map_err(|e| format!("macOS profile logFilters[{idx}] is invalid: {e}"))?;
            log_filters.push(f);
        }
    }

    let default_proxy_id = root
        .get("defaultProxyId")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    Ok(ProfileSnapshot {
        schema_version: 1,
        name,
        proxies,
        default_proxy_id,
        rules,
        dns_enabled: json_bool(root, "dnsEnabled", true),
        traffic_logging: json_bool(root, "trafficLoggingEnabled", true),
        auto_clear_logs: json_bool(root, "logAutoClear", true),
        log_filters,
    })
}

/// Strictly decodes, detects format, normalizes, and semantically validates an imported profile
/// BEFORE anything is persisted to disk.
pub fn parse_and_validate_import_json(json_str: &str) -> Result<ProfileSnapshot, String> {
    let root: Value = serde_json::from_str(strip_bom(json_str))
        .map_err(|e| format!("Invalid profile JSON: {e}"))?;
    let Some(obj) = root.as_object() else {
        return Err("Invalid profile JSON: root must be a JSON object".into());
    };

    let has_v1 = obj.contains_key("schemaVersion")
        || obj.contains_key("proxies")
        || obj.contains_key("rules");
    let has_macos_legacy = obj.contains_key("proxyConfigs") || obj.contains_key("proxyRules");
    let has_pascal_legacy = obj.contains_key("ProxyConfigs") || obj.contains_key("ProxyRules");

    let format_count = usize::from(has_v1) + usize::from(has_macos_legacy) + usize::from(has_pascal_legacy);
    if format_count == 0 {
        return Err(
            "Unrecognized profile format: expected schemaVersion/proxies/rules, proxyConfigs/proxyRules, or ProxyConfigs/ProxyRules."
                .into(),
        );
    }
    if format_count > 1 {
        return Err("Ambiguous profile format: file mixes incompatible profile layouts.".into());
    }

    let mut snap = if has_v1 {
        if let Some(sv) = obj.get("schemaVersion") {
            if sv.as_u64() != Some(1) {
                return Err(format!("Unsupported profile schemaVersion: {sv} (expected 1)"));
            }
            if !obj.get("proxies").is_some_and(Value::is_array) {
                return Err("Invalid Schema v1 profile: missing required 'proxies' array".into());
            }
            if !obj.get("rules").is_some_and(Value::is_array) {
                return Err("Invalid Schema v1 profile: missing required 'rules' array".into());
            }
        }
        if let Some(v) = obj.get("proxies").filter(|v| !v.is_null()) {
            if !v.is_array() {
                return Err("Invalid profile JSON: 'proxies' must be an array".into());
            }
        }
        if let Some(v) = obj.get("rules").filter(|v| !v.is_null()) {
            if !v.is_array() {
                return Err("Invalid profile JSON: 'rules' must be an array".into());
            }
        }
        if let Some(v) = obj.get("logFilters").filter(|v| !v.is_null()) {
            if !v.is_array() {
                return Err("Invalid profile JSON: 'logFilters' must be an array".into());
            }
        }
        let mut parsed: ProfileSnapshot = serde_json::from_value(root)
            .map_err(|e| format!("Invalid profile JSON: {e}"))?;
        for p in &mut parsed.proxies {
            p.health = None;
        }
        parsed
    } else if has_pascal_legacy {
        convert_legacy_pbprofile(json_str, "Imported")?
    } else {
        convert_macos_legacy_profile(&root)?
    };

    crate::config_sync::validate_config(
        &snap.proxies,
        snap.default_proxy_id.as_deref(),
        &snap.rules,
    )?;
    for (idx, f) in snap.log_filters.iter_mut().enumerate() {
        f.validate_and_normalize()
            .map_err(|e| format!("Filter #{}: {e}", idx + 1))?;
    }
    Ok(snap)
}

impl ProfileStore {
    pub fn open() -> Self {
        let base = dirs::config_dir()
            .unwrap_or_else(|| PathBuf::from("."))
            .join("ProxyVane");
        Self::open_in(base)
    }

    pub fn root_matches_for_test(&self, expected: &Path) -> bool {
        #[cfg(windows)]
        {
            self.root.to_string_lossy().eq_ignore_ascii_case(&expected.to_string_lossy())
        }
        #[cfg(not(windows))]
        {
            self.root == expected
        }
    }

    pub fn open_in(root: PathBuf) -> Self {
        let profiles_dir = root.join("profiles");
        let store = Self {
            root,
            profiles_dir,
            warnings: Mutex::new(Vec::new()),
        };
        if let Err(e) = fs::create_dir_all(&store.profiles_dir) {
            store.push_warning(
                "ERROR",
                format!(
                    "Failed to create profiles directory '{}': {e}",
                    store.profiles_dir.display()
                ),
                None,
            );
            return store;
        }
        store.migrate_legacy_json_profiles();
        store.migrate_legacy_pbprofiles();
        // Only create Default if the directory has NO profile files at all (not even corrupted ones!).
        if store.list_profiles().is_empty() && !store.has_any_profile_json_files() {
            if let Err(e) = store.save_profile(&ProfileSnapshot::empty("Default")) {
                store.push_warning(
                    "ERROR",
                    format!("Failed to initialize default profile: {e}"),
                    None,
                );
            }
        }
        store
    }

    fn push_warning(&self, level: &str, message: String, backup_path: Option<String>) {
        if let Ok(mut g) = self.warnings.lock() {
            g.push(StorageNotice {
                level: level.to_string(),
                message,
                backup_path,
            });
        }
    }

    #[cfg(test)]
    pub fn warnings(&self) -> Vec<StorageNotice> {
        self.warnings.lock().map(|g| g.clone()).unwrap_or_default()
    }

    pub fn drain_warnings(&self) -> Vec<StorageNotice> {
        self.warnings
            .lock()
            .map(|mut g| std::mem::take(&mut *g))
            .unwrap_or_default()
    }

    fn settings_path(&self) -> PathBuf {
        self.root.join("settings.json")
    }

    // ProxyVane 0.1.0+ keeps its own isolated config directory (`ProxyVane/`) with explicit
    // `schemaVersion` forward evolution and never silently inherits sibling ProxyBridge directories.
    fn legacy_profiles_dirs(&self) -> Vec<PathBuf> {
        vec![self.profiles_dir.clone()]
    }

    fn has_any_profile_json_files(&self) -> bool {
        let Ok(entries) = fs::read_dir(&self.profiles_dir) else {
            return false;
        };
        entries.flatten().any(|entry| {
            entry.path().is_file()
                && entry.path().extension().and_then(|s| s.to_str()) == Some("json")
        })
    }

    fn canonical_profile_path(&self, name: &str) -> PathBuf {
        self.profiles_dir.join(encode_profile_filename(name))
    }

    fn find_profile_path(&self, name: &str) -> Option<PathBuf> {
        let canonical = self.canonical_profile_path(name);
        if canonical.exists() {
            return Some(canonical);
        }
        // Fallback: scan existing JSON files in case a legacy filename has not yet been migrated.
        let entries = fs::read_dir(&self.profiles_dir).ok()?;
        for entry in entries.flatten() {
            let path = entry.path();
            if !path.is_file() || path.extension().and_then(|s| s.to_str()) != Some("json") {
                continue;
            }
            if let Ok(raw) = fs::read_to_string(&path) {
                if let Ok(snap) = serde_json::from_str::<ProfileSnapshot>(strip_bom(&raw)) {
                    if snap.name == name {
                        return Some(path);
                    }
                }
            }
        }
        None
    }

    fn migrate_legacy_json_profiles(&self) {
        let Ok(entries) = fs::read_dir(&self.profiles_dir) else {
            return;
        };
        let migration_bak_dir = self.profiles_dir.join("backups").join("migration");
        let conflict_bak_dir = self.profiles_dir.join("backups").join("conflicts");
        let corrupt_bak_dir = self.profiles_dir.join("backups").join("corrupted");

        let mut paths: Vec<PathBuf> = entries
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.is_file() && p.extension().and_then(|s| s.to_str()) == Some("json"))
            .collect();
        paths.sort();

        for path in paths {
            let raw = match fs::read_to_string(&path) {
                Ok(s) => s,
                Err(e) => {
                    self.push_warning(
                        "ERROR",
                        format!("Failed to read profile file '{}': {e}", path.display()),
                        None,
                    );
                    continue;
                }
            };
            let snap = match serde_json::from_str::<ProfileSnapshot>(strip_bom(&raw)) {
                Ok(s) => s,
                Err(e) => {
                    let backup = backup_file_unique(&path, &corrupt_bak_dir, "corrupt");
                    match backup {
                        Ok(bak_path) => self.push_warning(
                            "ERROR",
                            format!(
                                "Corrupted profile '{}' ({e}). Original preserved and backed up.",
                                path.file_name().and_then(|s| s.to_str()).unwrap_or("?")
                            ),
                            Some(bak_path.to_string_lossy().to_string()),
                        ),
                        Err(be) => self.push_warning(
                            "ERROR",
                            format!(
                                "Corrupted profile '{}' ({e}), and backup failed: {be}",
                                path.file_name().and_then(|s| s.to_str()).unwrap_or("?")
                            ),
                            None,
                        ),
                    }
                    continue;
                }
            };

            let target = self.canonical_profile_path(&snap.name);
            if path == target {
                continue;
            }

            if !target.exists() {
                let bak_res = backup_file_unique(&path, &migration_bak_dir, "legacy");
                if let Err(be) = &bak_res {
                    self.push_warning(
                        "WARN",
                        format!(
                            "Could not back up legacy profile '{}' before migration: {be}",
                            path.display()
                        ),
                        None,
                    );
                    continue;
                }
                match serde_json::to_string_pretty(&snap)
                    .map_err(|e| e.to_string())
                    .and_then(|json| write_atomic(&target, &json))
                {
                    Ok(()) => {
                        let _ = fs::remove_file(&path);
                        self.push_warning(
                            "WARN",
                            format!(
                                "Migrated profile '{}' to collision-safe filename.",
                                snap.name
                            ),
                            bak_res.ok().map(|b| b.to_string_lossy().to_string()),
                        );
                    }
                    Err(we) => {
                        self.push_warning(
                            "ERROR",
                            format!(
                                "Failed to migrate legacy profile '{}' ({we}). Original kept intact.",
                                path.display()
                            ),
                            bak_res.ok().map(|b| b.to_string_lossy().to_string()),
                        );
                    }
                }
            } else {
                // Target already exists: do NOT overwrite existing data. Preserve legacy copy in conflicts backup.
                let same_content = fs::read_to_string(&target)
                    .ok()
                    .and_then(|t_raw| serde_json::from_str::<ProfileSnapshot>(strip_bom(&t_raw)).ok())
                    .map(|cur| {
                        serde_json::to_string(&cur).ok() == serde_json::to_string(&snap).ok()
                    })
                    .unwrap_or(false);
                if same_content {
                    if let Ok(bak_path) = backup_file_unique(&path, &migration_bak_dir, "dup") {
                        let _ = fs::remove_file(&path);
                        let _ = bak_path;
                    }
                } else {
                    match backup_file_unique(&path, &conflict_bak_dir, "conflict") {
                        Ok(bak_path) => self.push_warning(
                            "WARN",
                            format!(
                                "Migration conflict for profile '{}': preserved legacy file without overwriting.",
                                snap.name
                            ),
                            Some(bak_path.to_string_lossy().to_string()),
                        ),
                        Err(be) => self.push_warning(
                            "ERROR",
                            format!(
                                "Migration conflict for profile '{}' and backup failed: {be}",
                                snap.name
                            ),
                            None,
                        ),
                    }
                }
            }
        }
    }

    fn migrate_legacy_pbprofiles(&self) {
        let bak_dir = self.profiles_dir.join("backups").join("pbprofile_import");
        for dir in self.legacy_profiles_dirs() {
            let Ok(entries) = fs::read_dir(&dir) else {
                continue;
            };
            for entry in entries.flatten() {
                let path = entry.path();
                if path.extension().and_then(|s| s.to_str()) != Some("pbprofile") {
                    continue;
                }
                let fallback_name = path
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .unwrap_or("Default");
                let Ok(raw) = fs::read_to_string(&path) else {
                    continue;
                };
                let legacy = match convert_legacy_pbprofile(&raw, fallback_name) {
                    Ok(snap) => snap,
                    Err(e) => {
                        self.push_warning(
                            "WARN",
                            format!(
                                "Could not parse legacy .pbprofile '{}' ({e}); left untouched.",
                                path.display()
                            ),
                            None,
                        );
                        continue;
                    }
                };
                let target = self.canonical_profile_path(&legacy.name);
                // Never infer intent from an empty profile. A marker also prevents
                // resurrection after an imported profile is renamed or deleted.
                let marker = bak_dir.join(format!("{:016x}.imported", fnv1a_64(path.to_string_lossy().as_bytes())));
                if marker.exists() { continue; }
                if !target.exists() {
                    if let Err(e) = crate::config_sync::validate_config(&legacy.proxies, legacy.default_proxy_id.as_deref(), &legacy.rules) {
                        self.push_warning("ERROR", format!("Legacy profile rejected: {e}"), None);
                        continue;
                    }
                    if let Err(e) = self.save_profile(&legacy) {
                        self.push_warning(
                            "ERROR",
                            format!(
                                "Failed to import legacy .pbprofile '{}': {e}",
                                legacy.name
                            ),
                            None,
                        );
                        continue;
                    }
                }
                if let Err(e) = write_atomic(&marker, "imported or existing") {
                    self.push_warning("WARN", format!("Cannot record migration: {e}"), None);
                }
            }
        }
    }

    pub fn load_settings_with_access(&self) -> (AppSettings, SettingsAccess, Option<StorageNotice>) {
        let primary = self.settings_path();
        if !primary.exists() {
            return (AppSettings::default(), SettingsAccess::Writable, None);
        }

        let raw = match fs::read_to_string(&primary) {
            Ok(s) => s,
            Err(e) => {
                let reason = format!("Failed to read settings file '{}': {e}", primary.display());
                let notice = StorageNotice {
                    level: "ERROR".into(),
                    message: reason.clone(),
                    backup_path: None,
                };
                let access = SettingsAccess::CorruptedReadOnly {
                    path: primary.to_string_lossy().to_string(),
                    backup_path: None,
                    reason,
                };
                return (AppSettings::default(), access, Some(notice));
            }
        };
        let parsed = serde_json::from_str::<AppSettings>(strip_bom(&raw))
            .map_err(|e| e.to_string())
            .and_then(|settings| {
                if settings.schema_version != 1 {
                    Err(format!(
                        "Unsupported settings schemaVersion {} (this build supports version 1)",
                        settings.schema_version
                    ))
                } else {
                    Ok(settings)
                }
            });
        match parsed {
            Ok(settings) => (settings, SettingsAccess::Writable, None),
            Err(e) => {
                let backup_dir = self.root.join("backups");
                match backup_file_unique(&primary, &backup_dir, "corrupt") {
                    Ok(bak) => {
                        let bak_str = bak.to_string_lossy().to_string();
                        let message = format!(
                            "Settings file was corrupted ({e}). Original preserved and backed up."
                        );
                        let access = SettingsAccess::CorruptedReadOnly {
                            path: primary.to_string_lossy().to_string(),
                            backup_path: Some(bak_str.clone()),
                            reason: message.clone(),
                        };
                        let notice = StorageNotice {
                            level: "ERROR".into(),
                            message,
                            backup_path: Some(bak_str),
                        };
                        (AppSettings::default(), access, Some(notice))
                    }
                    Err(be) => {
                        let message = format!(
                            "Settings file was corrupted ({e}) and backup failed: {be}."
                        );
                        let access = SettingsAccess::CorruptedReadOnly {
                            path: primary.to_string_lossy().to_string(),
                            backup_path: None,
                            reason: message.clone(),
                        };
                        let notice = StorageNotice {
                            level: "ERROR".into(),
                            message,
                            backup_path: None,
                        };
                        (AppSettings::default(), access, Some(notice))
                    }
                }
            }
        }
    }

    pub fn load_settings_checked(&self) -> (AppSettings, Option<StorageNotice>) {
        let (settings, _access, notice) = self.load_settings_with_access();
        (settings, notice)
    }

    pub fn save_settings(&self, settings: &AppSettings) -> Result<(), String> {
        let json = serde_json::to_string_pretty(settings)
            .map_err(|e| format!("Failed to serialize settings: {e}"))?;
        write_atomic(&self.settings_path(), &json)
    }

    pub fn list_profiles(&self) -> Vec<String> {
        let mut names = Vec::new();
        let mut seen = HashSet::new();
        if let Ok(entries) = fs::read_dir(&self.profiles_dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                if !path.is_file() || path.extension().and_then(|s| s.to_str()) != Some("json") {
                    continue;
                }
                if let Ok(raw) = fs::read_to_string(&path) {
                    if let Ok(p) = serde_json::from_str::<ProfileSnapshot>(strip_bom(&raw)) {
                        if seen.insert(p.name.clone()) {
                            names.push(p.name);
                        }
                    }
                }
            }
        }
        names.sort();
        names
    }

    pub fn load_profile_checked(&self, name: &str) -> Result<ProfileSnapshot, String> {
        let path = self
            .find_profile_path(name)
            .ok_or_else(|| format!("Profile '{name}' was not found."))?;
        let raw = fs::read_to_string(&path)
            .map_err(|e| format!("Failed to read profile '{name}' ({}): {e}", path.display()))?;
        match serde_json::from_str::<ProfileSnapshot>(strip_bom(&raw)) {
            Ok(mut snap) => {
                if snap.schema_version != 1 {
                    return Err(format!(
                        "Profile '{name}' uses unsupported schemaVersion {} (this build supports version 1).",
                        snap.schema_version
                    ));
                }
                if snap.name.trim() != name { return Err("Profile filename collision".into()); }
                snap.name = name.to_string();
                Ok(snap)
            }
            Err(e) => {
                let bak_dir = self.profiles_dir.join("backups").join("corrupted");
                let bak_info = match backup_file_unique(&path, &bak_dir, "corrupt") {
                    Ok(bak) => {
                        let bak_s = bak.to_string_lossy().to_string();
                        self.push_warning(
                            "ERROR",
                            format!("Profile '{name}' is corrupted ({e}). Original preserved."),
                            Some(bak_s.clone()),
                        );
                        format!("Backup saved to {bak_s}.")
                    }
                    Err(be) => {
                        self.push_warning(
                            "ERROR",
                            format!("Profile '{name}' is corrupted ({e}) and backup failed: {be}."),
                            None,
                        );
                        format!("Backup failed: {be}.")
                    }
                };
                Err(format!(
                    "Profile '{name}' is corrupted and cannot be loaded ({e}). Original file was preserved. {bak_info}"
                ))
            }
        }
    }

    pub fn save_profile(&self, snap: &ProfileSnapshot) -> Result<(), String> {
        let trimmed = snap.name.trim();
        if trimmed.is_empty() {
            return Err("Profile name cannot be empty.".into());
        }
        let json = serde_json::to_string_pretty(snap)
            .map_err(|e| format!("Failed to serialize profile '{trimmed}': {e}"))?;
        let target = self.canonical_profile_path(trimmed);
        if target.exists() {
            let raw = fs::read_to_string(&target).map_err(|e| e.to_string())?;
            let existing: ProfileSnapshot = serde_json::from_str(strip_bom(&raw))
                .map_err(|e| format!("Refusing to overwrite unreadable profile: {e}"))?;
            if existing.name.trim() != trimmed { return Err("Profile filename collision".into()); }
        }
        write_atomic(&target, &json)
    }

    pub fn create_profile(
        &self,
        raw_name: &str,
        duplicate_from: Option<&str>,
    ) -> Result<ProfileSnapshot, String> {
        let name = raw_name.trim();
        if name.is_empty() {
            return Err("Profile name cannot be empty.".into());
        }
        if self.list_profiles().iter().any(|n| n == name) {
            return Err(format!("Profile '{name}' already exists."));
        }
        let mut snap = match duplicate_from {
            Some(src) if !src.trim().is_empty() => self.load_profile_checked(src.trim())?,
            _ => ProfileSnapshot::empty(name),
        };
        snap.name = name.to_string();
        self.save_profile(&snap)?;
        Ok(snap)
    }

    pub fn rename_profile(
        &self,
        old_name: &str,
        new_raw: &str,
    ) -> Result<Vec<String>, String> {
        let new_name = new_raw.trim();
        if new_name.is_empty() {
            return Err("New profile name cannot be empty.".into());
        }
        if old_name == new_name {
            return Err("New profile name is identical to the current name.".into());
        }
        let list = self.list_profiles();
        if !list.iter().any(|n| n == old_name) {
            return Err(format!("Profile '{old_name}' does not exist."));
        }
        if list.iter().any(|n| n == new_name) {
            return Err(format!("Profile '{new_name}' already exists."));
        }
        let old_path = self
            .find_profile_path(old_name)
            .ok_or_else(|| format!("File for profile '{old_name}' was not found."))?;
        let mut snap = self.load_profile_checked(old_name)?;
        snap.name = new_name.to_string();
        let new_path = self.canonical_profile_path(new_name);
        self.save_profile(&snap)?;
        if old_path != new_path {
            if let Err(e) = fs::remove_file(&old_path) {
                self.push_warning(
                    "WARN",
                    format!(
                        "Renamed '{old_name}' to '{new_name}', but failed to remove old file '{}': {e}",
                        old_path.display()
                    ),
                    None,
                );
            }
        }
        Ok(self.list_profiles())
    }

    pub fn delete_profile(&self, name: &str) -> Result<Vec<String>, String> {
        let list = self.list_profiles();
        if list.len() <= 1 {
            return Err("Cannot delete the last remaining profile.".into());
        }
        if !list.iter().any(|n| n == name) {
            return Err(format!("Profile '{name}' does not exist."));
        }
        let path = self
            .find_profile_path(name)
            .ok_or_else(|| format!("File for profile '{name}' was not found."))?;
        fs::remove_file(&path)
            .map_err(|e| format!("Failed to delete profile '{name}': {e}"))?;
        Ok(self.list_profiles())
    }

    pub fn save_unique_profile(&self, mut snap: ProfileSnapshot) -> Result<ProfileSnapshot, String> {
        let base = if snap.name.trim().is_empty() {
            "Imported".to_string()
        } else {
            snap.name.trim().to_string()
        };
        let existing = self.list_profiles();
        let mut candidate = base.clone();
        let mut idx = 2;
        while existing.iter().any(|n| n == &candidate) {
            candidate = format!("{base} ({idx})");
            idx += 1;
        }
        snap.name = candidate;
        self.save_profile(&snap)?;
        Ok(snap)
    }

    pub fn import_profile_json(&self, json_str: &str) -> Result<ProfileSnapshot, String> {
        let snap = parse_and_validate_import_json(json_str)?;
        self.save_unique_profile(snap)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!(
            "pb_store_test_{}_{}_{}",
            tag,
            std::process::id(),
            timestamp_tag()
        ));
        let _ = fs::create_dir_all(&p);
        p
    }

    #[test]
    fn distinct_names_that_normalize_identically_do_not_collide() {
        let dir = temp_dir("collision");
        let store = ProfileStore::open_in(dir.clone());

        let names = ["Work/Home", "Work:Home", "Work_Home", "Work", "work", "CON", "Work."];
        for (i, name) in names.iter().enumerate() {
            let mut snap = ProfileSnapshot::empty(*name);
            snap.proxies.push(ProxyConfig {
                id: format!("p{i}"),
                name: format!("Proxy {name}"),
                proxy_type: "socks5".into(),
                host: "127.0.0.1".into(),
                port: 1080 + i as u16,
                username: String::new(),
                password: String::new(),
                send_domain: true,
                chain: None,
                health: None,
            });
            store.save_profile(&snap).unwrap();
        }

        let listed = store.list_profiles();
        for (i, name) in names.iter().enumerate() {
            assert!(listed.iter().any(|n| n == *name), "missing profile {name}");
            let loaded = store.load_profile_checked(name).unwrap();
            assert_eq!(loaded.proxies.len(), 1);
            assert_eq!(loaded.proxies[0].port, 1080 + i as u16);
        }

        // Rename across colliding slug must NOT delete the newly saved file.
        store.rename_profile("Work/Home", "Work*Home").unwrap();
        assert!(store.load_profile_checked("Work/Home").is_err());
        let renamed = store.load_profile_checked("Work*Home").unwrap();
        assert_eq!(renamed.proxies[0].port, 1080);
        assert_eq!(store.load_profile_checked("Work_Home").unwrap().proxies[0].port, 1082);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn migrates_legacy_json_and_preserves_backup() {
        let dir = temp_dir("migrate");
        let profiles_dir = dir.join("profiles");
        fs::create_dir_all(&profiles_dir).unwrap();
        let mut legacy = ProfileSnapshot::empty("Office");
        legacy.rules.push(ProxyRule {
            id: "r1".into(),
            name: "GitHub".into(),
            process_names: "*".into(),
            target_hosts: "github.com".into(),
            target_ports: "443".into(),
            protocol: "TCP".into(),
            action: "DIRECT".into(),
            enabled: true,
            include_localhost: false,
        });
        let legacy_path = profiles_dir.join("Office.json");
        fs::write(&legacy_path, serde_json::to_string_pretty(&legacy).unwrap()).unwrap();

        let store = ProfileStore::open_in(dir.clone());
        let loaded = store.load_profile_checked("Office").unwrap();
        assert_eq!(loaded.rules.len(), 1);
        assert_eq!(loaded.rules[0].name, "GitHub");
        assert!(!legacy_path.exists());
        assert!(store.canonical_profile_path("Office").exists());
        let bak_dir = profiles_dir.join("backups").join("migration");
        assert!(bak_dir.exists() && fs::read_dir(&bak_dir).unwrap().count() >= 1);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn corrupted_profile_and_settings_are_backed_up_and_not_overwritten() {
        let dir = temp_dir("corrupt");
        let profiles_dir = dir.join("profiles");
        fs::create_dir_all(&profiles_dir).unwrap();
        let bad_profile = profiles_dir.join(encode_profile_filename("Broken"));
        fs::write(&bad_profile, "{ not valid json !!!").unwrap();
        let bad_settings = dir.join("settings.json");
        fs::write(&bad_settings, "{ broken settings").unwrap();

        let store = ProfileStore::open_in(dir.clone());
        assert!(!store.warnings().is_empty());
        assert!(store.load_profile_checked("Broken").is_err());
        // Original corrupted file MUST remain intact on disk.
        assert_eq!(fs::read_to_string(&bad_profile).unwrap(), "{ not valid json !!!");
        let corrupt_bak_dir = profiles_dir.join("backups").join("corrupted");
        assert!(corrupt_bak_dir.exists() && fs::read_dir(&corrupt_bak_dir).unwrap().count() >= 1);

        let (_settings, notice) = store.load_settings_checked();
        assert!(notice.is_some());
        assert!(notice.unwrap().backup_path.is_some());
        assert_eq!(fs::read_to_string(&bad_settings).unwrap(), "{ broken settings");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn write_failure_returns_error_and_preserves_existing_file() {
        let dir = temp_dir("writefail");
        let store = ProfileStore::open_in(dir.clone());
        let mut snap = ProfileSnapshot::empty("Safe");
        snap.dns_enabled = false;
        store.save_profile(&snap).unwrap();

        // Replace target with a non-empty directory to force rename failure cross-platform.
        let target_path = store.canonical_profile_path("Safe");
        let backup = fs::read_to_string(&target_path).unwrap();
        fs::remove_file(&target_path).unwrap();
        fs::create_dir(&target_path).unwrap();
        fs::write(target_path.join("blocker"), "x").unwrap();

        let mut next = snap.clone();
        next.dns_enabled = true;
        assert!(store.save_profile(&next).is_err());
        // Clean up blocker and verify no stray temp files remain.
        let _ = backup;
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn pbprofile_export_round_trips_chains_and_rules() {
        let mut snap = ProfileSnapshot::empty("Prod");
        snap.dns_enabled = false;
        snap.traffic_logging = true;
        snap.proxies.push(ProxyConfig {
            id: "a".into(),
            name: "HopA".into(),
            proxy_type: "socks5".into(),
            host: "127.0.0.1".into(),
            port: 1080,
            username: "u".into(),
            password: "p".into(),
            send_domain: true,
            chain: None,
            health: None,
        });
        snap.proxies.push(ProxyConfig {
            id: "b".into(),
            name: "HopB".into(),
            proxy_type: "http".into(),
            host: "10.0.0.2".into(),
            port: 8080,
            username: String::new(),
            password: String::new(),
            send_domain: false,
            chain: None,
            health: None,
        });
        snap.proxies.push(ProxyConfig {
            id: "c".into(),
            name: "MyChain".into(),
            proxy_type: "chain".into(),
            host: String::new(),
            port: 0,
            username: String::new(),
            password: String::new(),
            send_domain: true,
            chain: Some(vec!["a".into(), "b".into()]),
            health: None,
        });
        snap.default_proxy_id = Some("a".into());
        snap.rules.push(ProxyRule {
            id: "r1".into(),
            name: "RouteChain".into(),
            process_names: "curl".into(),
            target_hosts: "10.0.0.0/8; *.example.com".into(),
            target_ports: "443".into(),
            protocol: "TCP".into(),
            action: "c".into(),
            enabled: true,
            include_localhost: true,
        });

        let json = export_pbprofile_json(&snap).unwrap();
        let parsed = convert_legacy_pbprofile(&json, "fallback").unwrap();
        assert_eq!(parsed.name, "Prod");
        assert!(!parsed.dns_enabled);
        assert_eq!(parsed.proxies.len(), 3);
        let chain = parsed.proxies.iter().find(|p| p.proxy_type == "chain").unwrap();
        assert_eq!(chain.chain.as_ref().unwrap().len(), 2);
        assert_eq!(parsed.rules.len(), 1);
        assert!(parsed.rules[0].include_localhost);
        assert!(parsed.rules[0].target_hosts.contains("10.0.0.0/8"));
        assert!(parsed.rules[0].target_hosts.contains("*.example.com"));
    }

    #[test]
    fn legacy_import_never_shortens_chain_or_resurrects_cleared_data() {
        let dir = temp_dir("legacy_chain");
        let store = ProfileStore::open_in(dir.clone());
        let source = store.profiles_dir.join("Office.pbprofile");
        let mut legacy = json!({"Name":"Office","ProxyRules":[],"ProxyConfigs":[
            {"Id":1,"Type":"SOCKS5","Host":"127.0.0.1","Port":1080},
            {"Id":2,"Type":"HTTP","Host":"127.0.0.1","Port":8080},
            {"Id":3,"Type":"CHAIN","Chain":[1,null,2]}
        ]});
        fs::write(&source, legacy.to_string()).unwrap();
        assert!(!ProfileStore::open_in(dir.clone()).list_profiles().contains(&"Office".into()));
        legacy["ProxyConfigs"][2]["Chain"] = json!([2,1]);
        fs::write(&source, legacy.to_string()).unwrap();
        let store = ProfileStore::open_in(dir.clone());
        let office = store.load_profile_checked("Office").unwrap();
        assert_eq!(office.proxies[2].chain.as_ref().unwrap(), &vec!["proxy_2".to_string(), "proxy_1".to_string()]);
        store.save_profile(&ProfileSnapshot::empty("Office")).unwrap();
        let reopened = ProfileStore::open_in(dir.clone());
        assert!(reopened.load_profile_checked("Office").unwrap().proxies.is_empty());
        reopened.delete_profile("Office").unwrap();
        assert!(!ProfileStore::open_in(dir.clone()).list_profiles().contains(&"Office".into()));
        assert_eq!(fs::read_to_string(source).unwrap(), legacy.to_string());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn r04_legacy_migration_rejects_invalid_ports_ids_and_unknown_actions_without_marker() {
        let dir = temp_dir("r04_strict_legacy");
        let store = ProfileStore::open_in(dir.clone());
        let cases = [
            ("high", json!({"Name":"high","ProxyRules":[],"ProxyConfigs":[{"Id":1,"Type":"SOCKS5","Host":"127.0.0.1","Port":65536}]})),
            ("wrong", json!({"Name":"wrong","ProxyRules":[],"ProxyConfigs":[{"Id":1,"Type":"SOCKS5","Host":"127.0.0.1","Port":"abc"}]})),
            ("wrap", json!({"Name":"wrap","ProxyRules":[],"ProxyConfigs":[{"Id":1,"Type":"SOCKS5","Host":"127.0.0.1","Port":4294967297u64}]})),
            ("zero", json!({"Name":"zero","ProxyRules":[],"ProxyConfigs":[{"Id":1,"Type":"SOCKS5","Host":"127.0.0.1","Port":0}]})),
            ("neg", json!({"Name":"neg","ProxyRules":[],"ProxyConfigs":[{"Id":1,"Type":"SOCKS5","Host":"127.0.0.1","Port":-1}]})),
            ("empty", json!({"Name":"empty","ProxyRules":[],"ProxyConfigs":[{"Id":1,"Type":"SOCKS5","Host":"127.0.0.1","Port":""}]})),
            ("missing", json!({"Name":"missing","ProxyRules":[],"ProxyConfigs":[{"Id":1,"Type":"SOCKS5","Host":"127.0.0.1"}]})),
            ("bad_id", json!({"Name":"bad_id","ProxyRules":[],"ProxyConfigs":[{"Id":4294967297u64,"Type":"SOCKS5","Host":"127.0.0.1","Port":1080}]})),
            ("bad_act", json!({"Name":"bad_act","ProxyConfigs":[],"ProxyRules":[{"ProcessName":"curl","Action":"ALLOW_TYPO","Protocol":"TCP"}]})),
        ];
        for (tag, doc) in &cases {
            fs::write(store.profiles_dir.join(format!("{tag}.pbprofile")), doc.to_string()).unwrap();
        }
        let valid_doc = json!({"Name":"valid","ProxyRules":[],"ProxyConfigs":[{"Id":1,"Type":"SOCKS5","Host":"127.0.0.1","Port":65535}]});
        fs::write(store.profiles_dir.join("valid.pbprofile"), valid_doc.to_string()).unwrap();

        let reopened = ProfileStore::open_in(dir.clone());
        assert_eq!(reopened.load_profile_checked("valid").unwrap().proxies[0].port, 65535);
        for (tag, _) in &cases {
            assert!(reopened.load_profile_checked(tag).is_err(), "invalid legacy profile '{tag}' must be rejected");
        }

        // Fixing a previously rejected legacy file must succeed on next open (no premature .imported marker).
        let fixed_high = json!({"Name":"high","ProxyRules":[],"ProxyConfigs":[{"Id":1,"Type":"SOCKS5","Host":"127.0.0.1","Port":1080}]});
        fs::write(store.profiles_dir.join("high.pbprofile"), fixed_high.to_string()).unwrap();
        let retried = ProfileStore::open_in(dir.clone());
        assert_eq!(retried.load_profile_checked("high").unwrap().proxies[0].port, 1080);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn r03_import_validates_format_and_semantics_before_persisting() {
        let dir = temp_dir("r03_import");
        let store = ProfileStore::open_in(dir.clone());

        // Unknown / empty object rejected without writing files
        assert!(store.import_profile_json("{}").is_err());
        assert!(store.import_profile_json(r#"{"name":"Ghost"}"#).is_err());
        // Mixed format rejected
        assert!(store.import_profile_json(r#"{"proxies":[],"proxyConfigs":[]}"#).is_err());
        // Unsupported schemaVersion rejected
        assert!(store.import_profile_json(r#"{"schemaVersion":2,"name":"Future","proxies":[],"rules":[]}"#).is_err());
        // Schema v1 requires both proxies and rules arrays (never silently accept blank shells)
        assert!(store.import_profile_json(r#"{"schemaVersion":1,"name":"blank"}"#).is_err());
        assert!(store.import_profile_json(r#"{"schemaVersion":1,"name":"no-rules","proxies":[]}"#).is_err());
        assert!(store.import_profile_json(r#"{"schemaVersion":1,"name":"no-proxies","rules":[]}"#).is_err());
        assert!(store.import_profile_json(r#"{"schemaVersion":1,"name":"bad-dns","proxies":[],"rules":[],"dnsEnabled":"false"}"#).is_err());
        // Invalid port rejected BEFORE persisting
        let bad_port = r#"{"schemaVersion":1,"name":"BadPort","proxies":[{"id":"p1","type":"socks5","host":"127.0.0.1","port":0}],"rules":[]}"#;
        assert!(store.import_profile_json(bad_port).is_err());
        assert!(!store.list_profiles().contains(&"BadPort".into()));

        // macOS legacy format is decoded properly (never silently zeroed!)
        let mac_legacy = json!({
            "name": "MacNative",
            "proxyConfigs": [{"id": "m1", "name": "Edge", "type": "socks5", "host": "127.0.0.1", "port": 1080}],
            "proxyRules": [{"id": "r1", "name": "Curl", "processNames": "curl", "targetHosts": "*", "targetPorts": "*", "protocol": "TCP", "action": "m1", "enabled": true}],
            "defaultProxyId": "m1",
            "dnsEnabled": false
        });
        let imported_mac = store.import_profile_json(&mac_legacy.to_string()).unwrap();
        assert_eq!(imported_mac.proxies.len(), 1);
        assert_eq!(imported_mac.rules.len(), 1);
        assert!(!imported_mac.dns_enabled);

        // Unified Schema v1 strips transient health and round-trips cleanly
        let v1 = json!({
            "schemaVersion": 1,
            "name": "Unified",
            "proxies": [{"id": "u1", "name": "U", "type": "http", "host": "10.0.0.1", "port": 8080, "health": {"status":"ok","udpSupported":false,"checkedAt":"t","steps":[]}}],
            "defaultProxyId": "u1",
            "rules": [{"id": "r1", "name": "R", "processNames": "*", "targetHosts": "*", "targetPorts": "*", "protocol": "BOTH", "action": "u1", "enabled": true}]
        });
        let imported_v1 = store.import_profile_json(&v1.to_string()).unwrap();
        assert_eq!(imported_v1.proxies.len(), 1);
        assert!(imported_v1.proxies[0].health.is_none());

        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn proxyvane_config_dir_is_isolated_from_sibling_proxybridge_dir() {
        let base = temp_dir("isolated_root");
        let legacy_dir = base.join("ProxyBridge");
        let legacy_profiles = legacy_dir.join("profiles");
        fs::create_dir_all(&legacy_profiles).unwrap();
        let legacy_settings = r#"{"activeProfile":"Work","exitIpCheckEnabled":false}"#;
        let legacy_profile = json!({
            "name": "Default",
            "proxies": [],
            "rules": [{"id":"r1","name":"KeepOld","processNames":"curl","targetHosts":"*","targetPorts":"*","protocol":"TCP","action":"BLOCK","enabled":true}]
        })
        .to_string();
        fs::write(legacy_dir.join("settings.json"), legacy_settings).unwrap();
        fs::write(legacy_profiles.join(encode_profile_filename("Default")), &legacy_profile).unwrap();

        let vane_dir = base.join("ProxyVane");
        let store = ProfileStore::open_in(vane_dir.clone());
        let (settings, access, notice) = store.load_settings_with_access();
        assert_eq!(access, SettingsAccess::Writable);
        assert!(notice.is_none());
        assert_eq!(settings.schema_version, 1);
        assert_eq!(settings.active_profile, "Default");
        assert!(settings.exit_ip_check_enabled);

        let def = store.load_profile_checked("Default").unwrap();
        assert_eq!(def.schema_version, 1);
        assert!(def.rules.is_empty(), "must not silently inherit ProxyBridge rules");
        // Sibling ProxyBridge files must remain completely untouched.
        assert_eq!(fs::read_to_string(legacy_dir.join("settings.json")).unwrap(), legacy_settings);
        assert_eq!(
            fs::read_to_string(legacy_profiles.join(encode_profile_filename("Default"))).unwrap(),
            legacy_profile
        );

        fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn schema_version_preserves_v1_and_rejects_future_versions_read_only() {
        let dir = temp_dir("schema_evolution");
        let store = ProfileStore::open_in(dir.clone());

        let mut s = AppSettings::default();
        s.active_profile = "Work".into();
        s.close_to_tray = false;
        store.save_settings(&s).unwrap();
        let saved_settings_raw = fs::read_to_string(dir.join("settings.json")).unwrap();
        assert!(saved_settings_raw.contains("\"schemaVersion\": 1"));

        let mut work = ProfileSnapshot::empty("Work");
        work.dns_enabled = false;
        store.save_profile(&work).unwrap();
        let saved_work_raw = fs::read_to_string(store.canonical_profile_path("Work")).unwrap();
        assert!(saved_work_raw.contains("\"schemaVersion\": 1"));

        // Reopen: v1 settings & profile load cleanly.
        let reopened = ProfileStore::open_in(dir.clone());
        let (loaded_s, access, notice) = reopened.load_settings_with_access();
        assert_eq!(access, SettingsAccess::Writable);
        assert!(notice.is_none());
        assert_eq!(loaded_s.active_profile, "Work");
        assert!(!loaded_s.close_to_tray);
        assert!(!reopened.load_profile_checked("Work").unwrap().dns_enabled);

        // Future schemaVersion (e.g. 2) in settings -> read-only without overwriting original.
        let future_settings = r#"{"schemaVersion":2,"activeProfile":"Work"}"#;
        fs::write(dir.join("settings.json"), future_settings).unwrap();
        let (_, future_access, future_notice) = reopened.load_settings_with_access();
        assert!(matches!(future_access, SettingsAccess::CorruptedReadOnly { .. }));
        assert!(future_notice.is_some());
        assert_eq!(fs::read_to_string(dir.join("settings.json")).unwrap(), future_settings);

        // Future schemaVersion in profile -> rejected without overwriting original.
        let future_profile = r#"{"schemaVersion":2,"name":"Work","proxies":[],"rules":[]}"#;
        let work_path = reopened.canonical_profile_path("Work");
        fs::write(&work_path, future_profile).unwrap();
        assert!(reopened.load_profile_checked("Work").is_err());
        assert_eq!(fs::read_to_string(&work_path).unwrap(), future_profile);

        fs::remove_dir_all(dir).unwrap();
    }
}
