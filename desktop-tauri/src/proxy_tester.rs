use crate::models::{ProxyConfig, ProxyTestResult, ProxyTestStep};
use chrono::Local;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
use std::io::{self, Read, Write};
use std::net::{IpAddr, TcpStream, ToSocketAddrs};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

const DEFAULT_EXIT_ENDPOINT: &str = "https://api.ip.sb/geoip";
const HTTP_HEADER_LIMIT: usize = 8192;
const EXIT_IP_BODY_LIMIT: usize = 65_536;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
const EXIT_IP_TOTAL_TIMEOUT: Duration = Duration::from_secs(8);
const MAX_CHUNK_LINE_LEN: usize = 128;

trait DeadlineStream: Read + Write {
    fn apply_read_deadline(&self, deadline: Instant) -> Result<(), String>;
    fn apply_write_deadline(&self, deadline: Instant) -> Result<(), String>;
}

impl<T: DeadlineStream + ?Sized> DeadlineStream for Box<T> {
    fn apply_read_deadline(&self, deadline: Instant) -> Result<(), String> {
        (**self).apply_read_deadline(deadline)
    }

    fn apply_write_deadline(&self, deadline: Instant) -> Result<(), String> {
        (**self).apply_write_deadline(deadline)
    }
}

impl DeadlineStream for TcpStream {
    fn apply_read_deadline(&self, deadline: Instant) -> Result<(), String> {
        let now = Instant::now();
        if now >= deadline {
            return Err("request timed out".into());
        }
        let rem = deadline.saturating_duration_since(now);
        if rem.is_zero() {
            return Err("request timed out".into());
        }
        self.set_read_timeout(Some(rem))
            .map_err(|e| format!("failed to set socket read timeout: {e}"))?;
        Ok(())
    }

    fn apply_write_deadline(&self, deadline: Instant) -> Result<(), String> {
        let now = Instant::now();
        if now >= deadline {
            return Err("request timed out".into());
        }
        let rem = deadline.saturating_duration_since(now);
        if rem.is_zero() {
            return Err("request timed out".into());
        }
        self.set_write_timeout(Some(rem))
            .map_err(|e| format!("failed to set socket write timeout: {e}"))?;
        Ok(())
    }
}

fn read_exact_deadline<S: DeadlineStream>(
    stream: &mut S,
    mut buf: &mut [u8],
    deadline: Instant,
) -> Result<(), String> {
    while !buf.is_empty() {
        stream.apply_read_deadline(deadline)?;
        match stream.read(buf) {
            Ok(0) => return Err("unexpected EOF".into()),
            Ok(n) => buf = &mut buf[n..],
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
                ) =>
            {
                return Err("request timed out".into());
            }
            Err(e) => return Err(e.to_string()),
        }
    }
    Ok(())
}

fn write_all_deadline<S: DeadlineStream>(
    stream: &mut S,
    mut buf: &[u8],
    deadline: Instant,
) -> Result<(), String> {
    while !buf.is_empty() {
        stream.apply_write_deadline(deadline)?;
        match stream.write(buf) {
            Ok(0) => return Err("write failed (zero bytes written)".into()),
            Ok(n) => buf = &buf[n..],
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
                ) =>
            {
                return Err("request timed out".into());
            }
            Err(e) => return Err(e.to_string()),
        }
    }
    loop {
        stream.apply_write_deadline(deadline)?;
        match stream.flush() {
            Ok(()) => return Ok(()),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
                ) =>
            {
                return Err("request timed out".into());
            }
            Err(e) => return Err(e.to_string()),
        }
    }
}

/// Preserves any bytes already read past HTTP CONNECT `\r\n\r\n` so tunnel payload is never dropped.
struct PrefixedStream<S> {
    prefix: Vec<u8>,
    offset: usize,
    inner: S,
}

impl<S> PrefixedStream<S> {
    fn new(prefix: Vec<u8>, inner: S) -> Self {
        Self {
            prefix,
            offset: 0,
            inner,
        }
    }
}

impl<S: Read> Read for PrefixedStream<S> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.offset < self.prefix.len() {
            let avail = &self.prefix[self.offset..];
            let n = avail.len().min(buf.len());
            buf[..n].copy_from_slice(&avail[..n]);
            self.offset += n;
            return Ok(n);
        }
        self.inner.read(buf)
    }
}

impl<S: Write> Write for PrefixedStream<S> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.inner.write(buf)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

impl<S: DeadlineStream> DeadlineStream for PrefixedStream<S> {
    fn apply_read_deadline(&self, deadline: Instant) -> Result<(), String> {
        if self.offset < self.prefix.len() {
            if Instant::now() >= deadline {
                return Err("request timed out".into());
            }
            return Ok(());
        }
        self.inner.apply_read_deadline(deadline)
    }

    fn apply_write_deadline(&self, deadline: Instant) -> Result<(), String> {
        self.inner.apply_write_deadline(deadline)
    }
}

fn now_hms() -> String {
    Local::now().format("%H:%M:%S").to_string()
}

pub fn test_proxy(
    config: &ProxyConfig,
    target_host: &str,
    target_port: u16,
    check_exit_ip: bool,
    exit_ip_endpoint: &str,
) -> ProxyTestResult {
    let checked_at = now_hms();
    let is_socks5 = config.proxy_type.eq_ignore_ascii_case("socks5");
    let has_auth = !config.username.is_empty() && !config.password.is_empty();
    let target = target_host.trim();
    let mut steps = Vec::new();

    // Step 1: Connect to proxy server
    let Some((mut stream, connect_ms)) = open_tcp(&config.host, config.port, 5) else {
        steps.push(ProxyTestStep {
            key: "step1".into(),
            ok: false,
            detail: format!("Could not connect to {}:{}", config.host, config.port),
        });
        steps.push(ProxyTestStep {
            key: "step2".into(),
            ok: false,
            detail: "Skipped — proxy unreachable".into(),
        });
        steps.push(ProxyTestStep {
            key: "step3".into(),
            ok: false,
            detail: "—".into(),
        });
        if is_socks5 {
            steps.push(ProxyTestStep {
                key: "step4".into(),
                ok: false,
                detail: "—".into(),
            });
        }
        if check_exit_ip {
            steps.push(ProxyTestStep {
                key: "step5".into(),
                ok: false,
                detail: "—".into(),
            });
        }
        return ProxyTestResult {
            status: "error".into(),
            latency_ms: None,
            udp_supported: false,
            udp_status: Some(if is_socks5 { "failed" } else { "unsupported" }.into()),
            exit_ip: None,
            exit_region: None,
            checked_at,
            steps,
        };
    };

    steps.push(ProxyTestStep {
        key: "step1".into(),
        ok: true,
        detail: format!(
            "TCP connected to {}:{} ({} ms)",
            config.host, config.port, connect_ms
        ),
    });

    // Step 2: Tunnel through proxy to target
    let step2_deadline = Instant::now() + HANDSHAKE_TIMEOUT;
    let (connected, step2_detail) = if is_socks5 {
        match socks5_handshake(&mut stream, config, has_auth, step2_deadline) {
            Ok(()) => match socks5_connect(&mut stream, target, target_port, step2_deadline) {
                Ok(()) => {
                    let req = format!(
                        "GET / HTTP/1.0\r\nHost: {}\r\nConnection: close\r\n\r\n",
                        target
                    );
                    let _ = write_all_deadline(&mut stream, req.as_bytes(), step2_deadline);
                    let mut buf = [0u8; 512];
                    let n = if stream.apply_read_deadline(step2_deadline).is_ok() {
                        stream.read(&mut buf).unwrap_or(0)
                    } else {
                        0
                    };
                    let first = String::from_utf8_lossy(&buf[..n])
                        .lines()
                        .next()
                        .unwrap_or("connected")
                        .to_string();
                    (
                        true,
                        format!("{} via SOCKS5 → {}:{}", first, target, target_port),
                    )
                }
                Err(reason) => (false, format!("SOCKS5 CONNECT failed: {}", reason)),
            },
            Err(reason) => (false, format!("SOCKS5 handshake failed: {}", reason)),
        }
    } else {
        match http_connect(&mut stream, config, target, target_port, step2_deadline) {
            Ok((line, _tail)) => (
                true,
                format!("{} via HTTP → {}:{}", line, target, target_port),
            ),
            Err(line) => (false, format!("HTTP CONNECT failed: {}", line)),
        }
    };
    drop(stream);

    steps.push(ProxyTestStep {
        key: "step2".into(),
        ok: connected,
        detail: step2_detail,
    });

    // Step 3: Fresh latency measurement
    let latency_ms = open_tcp(&config.host, config.port, 5).map(|(_, ms)| ms);
    steps.push(match latency_ms {
        Some(ms) => ProxyTestStep {
            key: "step3".into(),
            ok: true,
            detail: format!("{} ms round-trip", ms),
        },
        None => ProxyTestStep {
            key: "step3".into(),
            ok: false,
            detail: "Could not measure latency".into(),
        },
    });

    // Step 4: SOCKS5 UDP ASSOCIATE support
    let mut udp_supported = false;
    let mut udp_status = if is_socks5 { "failed" } else { "unsupported" };
    if is_socks5 {
        let step4_deadline = Instant::now() + HANDSHAKE_TIMEOUT;
        if let Some((mut s4, _)) = open_tcp_deadline(&config.host, config.port, step4_deadline) {
            if socks5_handshake(&mut s4, config, has_auth, step4_deadline).is_ok() {
                match socks5_udp_associate(&mut s4, step4_deadline) {
                    Ok(relay) => {
                        udp_supported = true;
                        udp_status = "associated";
                        steps.push(ProxyTestStep {
                            key: "step4".into(),
                            ok: true,
                            detail: format!(
                                "UDP ASSOCIATE granted (relay {}; packet round-trip not tested)",
                                relay
                            ),
                        });
                    }
                    Err(reason) => steps.push(ProxyTestStep {
                        key: "step4".into(),
                        ok: false,
                        detail: format!("UDP ASSOCIATE rejected: {}", reason),
                    }),
                }
            } else {
                steps.push(ProxyTestStep {
                    key: "step4".into(),
                    ok: false,
                    detail: "Handshake failed".into(),
                });
            }
        } else {
            steps.push(ProxyTestStep {
                key: "step4".into(),
                ok: false,
                detail: "Could not connect to proxy".into(),
            });
        }
    } else {
        steps.push(ProxyTestStep {
            key: "step4".into(),
            ok: false,
            detail: "HTTP proxies carry TCP only (UDP falls back to Direct)".into(),
        });
    }

    // Step 5: Optional Exit IP & Region check (only on explicit user click)
    let mut exit_ip = None;
    let mut exit_region = None;
    if check_exit_ip {
        if connected {
            let endpoint = if exit_ip_endpoint.trim().is_empty() {
                DEFAULT_EXIT_ENDPOINT
            } else {
                exit_ip_endpoint.trim()
            };
            match fetch_exit_ip_via_proxy(config, endpoint) {
                ExitIpOutcome::Found(ip, region) => {
                    let display = match &region {
                        Some(r) => format!("{} · {}", r, ip),
                        None => ip.clone(),
                    };
                    exit_ip = Some(ip);
                    exit_region = region;
                    steps.push(ProxyTestStep {
                        key: "step5".into(),
                        ok: true,
                        detail: display,
                    });
                }
                ExitIpOutcome::Failed(reason) => {
                    steps.push(ProxyTestStep {
                        key: "step5".into(),
                        ok: false,
                        detail: reason,
                    });
                }
            }
        } else {
            steps.push(ProxyTestStep {
                key: "step5".into(),
                ok: false,
                detail: "Skipped — tunnel failed".into(),
            });
        }
    }

    let status = if !connected {
        "error"
    } else if latency_ms.unwrap_or(0) > 150 {
        "warn"
    } else {
        "ok"
    };

    ProxyTestResult {
        status: status.into(),
        latency_ms,
        udp_supported,
        udp_status: Some(udp_status.into()),
        exit_ip,
        exit_region,
        checked_at,
        steps,
    }
}

/// Tests a saved proxy chain with real nested CONNECT tunnels. The first hop
/// receives a direct TCP connection; every later hop is reached through the
/// tunnel established by its predecessor. No single-hop health result is
/// substituted for end-to-end chain connectivity.
pub fn test_proxy_chain(
    hops: &[ProxyConfig],
    target_host: &str,
    target_port: u16,
    check_exit_ip: bool,
    exit_ip_endpoint: &str,
) -> ProxyTestResult {
    test_proxy_chain_with_connect_timeout(
        hops,
        target_host,
        target_port,
        check_exit_ip,
        exit_ip_endpoint,
        HANDSHAKE_TIMEOUT,
    )
}

fn test_proxy_chain_with_connect_timeout(
    hops: &[ProxyConfig],
    target_host: &str,
    target_port: u16,
    check_exit_ip: bool,
    exit_ip_endpoint: &str,
    per_hop_timeout: Duration,
) -> ProxyTestResult {
    let checked_at = now_hms();
    let target = target_host.trim();
    let timeout = per_hop_timeout.saturating_mul(hops.len().max(1) as u32);
    let connected = open_proxy_chain(hops, target, target_port, timeout);
    let mut steps = Vec::new();
    let mut latency_ms = None;
    let mut stream = None;

    match connected {
        Ok((connected_stream, elapsed_ms)) => {
            latency_ms = Some(elapsed_ms);
            stream = Some(connected_stream);
            steps.push(ProxyTestStep {
                key: "step1".into(),
                ok: true,
                detail: format!("TCP connected to chain hop 1 ({})", hops[0].id),
            });
            steps.push(ProxyTestStep {
                key: "step2".into(),
                ok: true,
                detail: format!(
                    "{}-hop CONNECT tunnel established to {}:{}",
                    hops.len(),
                    target,
                    target_port
                ),
            });
            steps.push(ProxyTestStep {
                key: "step3".into(),
                ok: true,
                detail: format!("{elapsed_ms} ms end-to-end tunnel setup"),
            });
        }
        Err(reason) => {
            steps.push(ProxyTestStep {
                key: "step2".into(),
                ok: false,
                detail: reason,
            });
            steps.push(ProxyTestStep {
                key: "step3".into(),
                ok: false,
                detail: "Skipped — chain tunnel failed".into(),
            });
        }
    }

    // Verify that the final tunnel carries application bytes, not merely that
    // each proxy returned a successful CONNECT response.
    if let Some(connected_stream) = &mut stream {
        let deadline = Instant::now() + HANDSHAKE_TIMEOUT;
        let request = format!(
            "GET / HTTP/1.0\r\nHost: {}\r\nConnection: close\r\n\r\n",
            target
        );
        match write_all_deadline(connected_stream, request.as_bytes(), deadline) {
            Ok(()) => {
                let mut buf = [0u8; 512];
                if connected_stream.apply_read_deadline(deadline).is_ok() {
                    if let Ok(n) = connected_stream.read(&mut buf) {
                        let first = String::from_utf8_lossy(&buf[..n])
                            .lines()
                            .next()
                            .unwrap_or("connected")
                            .to_string();
                        if let Some(step) = steps.iter_mut().find(|step| step.key == "step2") {
                            step.detail = format!("{}; target replied: {}", step.detail, first);
                        }
                    }
                }
            }
            Err(reason) => {
                latency_ms = None;
                stream = None;
                if let Some(step) = steps.iter_mut().find(|step| step.key == "step2") {
                    step.ok = false;
                    step.detail = format!("Final hop target write failed: {reason}");
                }
            }
        }
    }
    drop(stream);

    steps.push(ProxyTestStep {
        key: "step4".into(),
        ok: false,
        detail: "Proxy chain testing supports TCP CONNECT only; UDP is unsupported".into(),
    });

    let tunnel_ok = latency_ms.is_some();
    let mut exit_ip = None;
    let mut exit_region = None;
    if check_exit_ip {
        if tunnel_ok {
            let endpoint = if exit_ip_endpoint.trim().is_empty() {
                DEFAULT_EXIT_ENDPOINT
            } else {
                exit_ip_endpoint.trim()
            };
            match fetch_exit_ip_via_chain(hops, endpoint) {
                ExitIpOutcome::Found(ip, region) => {
                    exit_ip = Some(ip.clone());
                    exit_region = region.clone();
                    steps.push(ProxyTestStep {
                        key: "step5".into(),
                        ok: true,
                        detail: match region {
                            Some(region) => format!("{region} · {ip}"),
                            None => ip,
                        },
                    });
                }
                ExitIpOutcome::Failed(reason) => {
                    steps.push(ProxyTestStep {
                        key: "step5".into(),
                        ok: false,
                        detail: reason,
                    });
                }
            }
        } else {
            steps.push(ProxyTestStep {
                key: "step5".into(),
                ok: false,
                detail: "Skipped — chain tunnel failed".into(),
            });
        }
    }

    let status = if !tunnel_ok {
        "error"
    } else if latency_ms.unwrap_or(0) > 150 {
        "warn"
    } else {
        "ok"
    };
    ProxyTestResult {
        status: status.into(),
        latency_ms,
        udp_supported: false,
        udp_status: Some("unsupported".into()),
        exit_ip,
        exit_region,
        checked_at,
        steps,
    }
}

fn open_proxy_chain(
    hops: &[ProxyConfig],
    target_host: &str,
    target_port: u16,
    timeout: Duration,
) -> Result<(Box<dyn DeadlineStream>, u32), String> {
    if hops.len() < 2 {
        return Err("Proxy chain testing requires at least two single-proxy hops".into());
    }
    let started = Instant::now();
    let deadline = started + timeout;
    let first = &hops[0];
    let (first_stream, _) =
        open_tcp_deadline(&first.host, first.port, deadline).ok_or_else(|| {
            format!(
                "Proxy chain hop 1 ({}) could not establish TCP or timed out",
                first.id
            )
        })?;
    let mut stream: Box<dyn DeadlineStream> = Box::new(first_stream);

    for (index, hop) in hops.iter().enumerate() {
        let (host, port) = hops
            .get(index + 1)
            .map(|next| (next.host.as_str(), next.port))
            .unwrap_or((target_host, target_port));
        let has_auth = !hop.username.is_empty() && !hop.password.is_empty();
        let result = if hop.proxy_type.eq_ignore_ascii_case("socks5") {
            socks5_handshake(&mut stream, hop, has_auth, deadline)
                .and_then(|_| socks5_connect(&mut stream, host, port, deadline))
                .map(|_| Vec::new())
        } else if hop.proxy_type.eq_ignore_ascii_case("http") {
            http_connect(&mut stream, hop, host, port, deadline).map(|(_, tail)| tail)
        } else {
            Err(format!("unsupported proxy type '{}'", hop.proxy_type))
        };
        let tail = result.map_err(|reason| {
            format!(
                "Proxy chain hop {} ({}) CONNECT to {}:{} failed: {}",
                index + 1,
                hop.id,
                host,
                port,
                reason
            )
        })?;
        if !tail.is_empty() {
            stream = Box::new(PrefixedStream::new(tail, stream));
        }
    }
    let elapsed_ms = started.elapsed().as_millis().min(u32::MAX as u128) as u32;
    Ok((stream, elapsed_ms))
}

fn open_tcp(host: &str, port: u16, timeout_secs: u64) -> Option<(TcpStream, u32)> {
    let deadline = Instant::now() + Duration::from_secs(timeout_secs);
    open_tcp_deadline(host, port, deadline)
}

fn connect_budget(deadline: Instant, resolved_at: Instant) -> Option<Duration> {
    deadline
        .checked_duration_since(resolved_at)
        .filter(|d| !d.is_zero())
}

fn open_tcp_deadline(host: &str, port: u16, deadline: Instant) -> Option<(TcpStream, u32)> {
    if Instant::now() >= deadline {
        return None;
    }
    // The system resolver is synchronous. Charge its elapsed time to the same
    // budget and do not start a connection after the deadline.
    let addr = format!("{}:{}", host, port)
        .to_socket_addrs()
        .ok()?
        .next()?;
    let start = Instant::now();
    let rem = connect_budget(deadline, start)?;
    let stream = TcpStream::connect_timeout(&addr, rem).ok()?;
    let ms = start.elapsed().as_millis() as u32;
    let rem_after = deadline.saturating_duration_since(Instant::now());
    if rem_after.is_zero() {
        return None;
    }
    stream.set_read_timeout(Some(rem_after)).ok()?;
    stream.set_write_timeout(Some(rem_after)).ok()?;
    Some((stream, ms))
}

fn socks5_handshake<S: DeadlineStream>(
    stream: &mut S,
    config: &ProxyConfig,
    has_auth: bool,
    deadline: Instant,
) -> Result<(), String> {
    let greeting: &[u8] = if has_auth {
        &[0x05, 0x02, 0x00, 0x02]
    } else {
        &[0x05, 0x01, 0x00]
    };
    write_all_deadline(stream, greeting, deadline)?;
    let mut resp = [0u8; 2];
    read_exact_deadline(stream, &mut resp, deadline)?;
    if resp[0] != 0x05 {
        return Err("invalid SOCKS5 version".into());
    }
    match resp[1] {
        0x00 => Ok(()),
        0x02 => {
            if !has_auth {
                return Err("proxy requires authentication".into());
            }
            let u = config.username.as_bytes();
            let p = config.password.as_bytes();
            if u.len() > 255 || p.len() > 255 {
                return Err("credentials too long".into());
            }
            let mut req = Vec::with_capacity(3 + u.len() + p.len());
            req.push(0x01);
            req.push(u.len() as u8);
            req.extend_from_slice(u);
            req.push(p.len() as u8);
            req.extend_from_slice(p);
            write_all_deadline(stream, &req, deadline)?;
            let mut ar = [0u8; 2];
            read_exact_deadline(stream, &mut ar, deadline)?;
            if ar[0] == 0x01 && ar[1] == 0x00 {
                Ok(())
            } else {
                Err("authentication rejected".into())
            }
        }
        _ => Err("unsupported auth method".into()),
    }
}

fn socks5_connect<S: DeadlineStream>(
    stream: &mut S,
    host: &str,
    port: u16,
    deadline: Instant,
) -> Result<(), String> {
    let hb = host.as_bytes();
    if hb.is_empty() || hb.len() > 255 {
        return Err(format!(
            "SOCKS5 target host length {} is out of valid 1..=255 range",
            hb.len()
        ));
    }
    let mut req = Vec::with_capacity(7 + hb.len());
    req.extend_from_slice(&[0x05, 0x01, 0x00, 0x03, hb.len() as u8]);
    req.extend_from_slice(hb);
    req.push((port >> 8) as u8);
    req.push((port & 0xFF) as u8);
    write_all_deadline(stream, &req, deadline)?;
    let mut head = [0u8; 4];
    read_exact_deadline(stream, &mut head, deadline)?;
    if head[0] != 0x05 || head[1] != 0x00 {
        return Err(format!("REP=0x{:02x}", head[1]));
    }
    let _ = read_bound_addr(stream, head[3], deadline)?;
    Ok(())
}

fn socks5_udp_associate<S: DeadlineStream>(
    stream: &mut S,
    deadline: Instant,
) -> Result<String, String> {
    let req = [0x05u8, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
    write_all_deadline(stream, &req, deadline)?;
    let mut head = [0u8; 4];
    read_exact_deadline(stream, &mut head, deadline)?;
    if head[0] != 0x05 || head[1] != 0x00 {
        return Err(format!("REP=0x{:02x}", head[1]));
    }
    read_bound_addr(stream, head[3], deadline)
}

fn read_bound_addr<S: DeadlineStream>(
    stream: &mut S,
    atyp: u8,
    deadline: Instant,
) -> Result<String, String> {
    let host = match atyp {
        0x01 => {
            let mut a = [0u8; 4];
            read_exact_deadline(stream, &mut a, deadline)?;
            format!("{}.{}.{}.{}", a[0], a[1], a[2], a[3])
        }
        0x04 => {
            let mut a = [0u8; 16];
            read_exact_deadline(stream, &mut a, deadline)?;
            let mut parts = Vec::with_capacity(8);
            for i in (0..16).step_by(2) {
                parts.push(format!("{:x}", u16::from_be_bytes([a[i], a[i + 1]])));
            }
            parts.join(":")
        }
        0x03 => {
            let mut l = [0u8; 1];
            read_exact_deadline(stream, &mut l, deadline)?;
            let mut d = vec![0u8; l[0] as usize];
            read_exact_deadline(stream, &mut d, deadline)?;
            String::from_utf8_lossy(&d).to_string()
        }
        _ => return Err("bad address type".into()),
    };
    let mut p = [0u8; 2];
    read_exact_deadline(stream, &mut p, deadline)?;
    Ok(format!("{}:{}", host, u16::from_be_bytes(p)))
}

fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity((input.len() + 2) / 3 * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3F) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[((n >> 6) & 0x3F) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(n & 0x3F) as usize] as char
        } else {
            '='
        });
    }
    out
}

/// Reads an HTTP/1.x header block up to `\r\n\r\n` (max `HTTP_HEADER_LIMIT` bytes)
/// using incremental 3-byte lookback, returning `(header_bytes_without_crlfcrlf, trailing_bytes)`.
fn read_http_headers<S: DeadlineStream>(
    stream: &mut S,
    deadline: Instant,
    label: &str,
) -> Result<(Vec<u8>, Vec<u8>), String> {
    let mut buf = Vec::with_capacity(512);
    let mut scanned = 0usize;
    let mut tmp = [0u8; 1024];

    loop {
        let search_len = buf.len().min(HTTP_HEADER_LIMIT);
        let from = scanned.min(search_len).saturating_sub(3);
        if let Some(pos) = buf[from..search_len]
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
        {
            let header_end = from + pos + 4;
            let tail = buf[header_end..].to_vec();
            buf.truncate(header_end - 4);
            return Ok((buf, tail));
        }
        scanned = search_len;
        if buf.len() >= HTTP_HEADER_LIMIT {
            return Err(format!(
                "{label} response headers exceed {HTTP_HEADER_LIMIT} bytes"
            ));
        }

        stream.apply_read_deadline(deadline)?;
        let max_read = (HTTP_HEADER_LIMIT - buf.len() + 256).min(tmp.len());
        match stream.read(&mut tmp[..max_read]) {
            Ok(0) => return Err(format!("{label} response truncated before end of headers")),
            Ok(n) => buf.extend_from_slice(&tmp[..n]),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
                ) =>
            {
                return Err(format!("{label} timed out waiting for response headers"));
            }
            Err(e) => return Err(format!("{label} read error: {e}")),
        }
    }
}

/// Parses strictly `HTTP/1.0 <code>[ reason]` or `HTTP/1.1 <code>[ reason]` on the first line only.
fn parse_http_status_line(head: &[u8]) -> Result<u16, String> {
    let first_line_end = head
        .windows(2)
        .position(|w| w == b"\r\n")
        .unwrap_or(head.len());
    let status_line = &head[..first_line_end];
    let rest = status_line
        .strip_prefix(b"HTTP/1.1 ")
        .or_else(|| status_line.strip_prefix(b"HTTP/1.0 "))
        .ok_or_else(|| "invalid HTTP status line".to_string())?;
    if rest.len() < 3 || !rest[..3].iter().all(|b| b.is_ascii_digit()) {
        return Err("invalid HTTP status code".into());
    }
    if rest.len() > 3 && rest[3] != b' ' {
        return Err("malformed HTTP status delimiter".into());
    }
    let code =
        ((rest[0] - b'0') as u16) * 100 + ((rest[1] - b'0') as u16) * 10 + (rest[2] - b'0') as u16;
    Ok(code)
}

/// Performs HTTP CONNECT and returns `(status_summary, trailing_tunnel_bytes)` without ever dropping
/// bytes that arrived after `\r\n\r\n` or leaking auth/header contents in error messages.
fn http_connect<S: DeadlineStream>(
    stream: &mut S,
    config: &ProxyConfig,
    host: &str,
    port: u16,
    deadline: Instant,
) -> Result<(String, Vec<u8>), String> {
    if host.is_empty()
        || host
            .bytes()
            .any(|b| b < 0x20 || b == 0x7F || b.is_ascii_whitespace())
    {
        return Err("invalid CONNECT target host".into());
    }
    let target = if host.contains(':') {
        format!("[{}]", host)
    } else {
        host.to_string()
    };
    let mut req = format!(
        "CONNECT {}:{} HTTP/1.1\r\nHost: {}:{}\r\n",
        target, port, target, port
    );
    if !config.username.is_empty() && !config.password.is_empty() {
        let cred = base64_encode(format!("{}:{}", config.username, config.password).as_bytes());
        req.push_str(&format!("Proxy-Authorization: Basic {}\r\n", cred));
    }
    req.push_str("\r\n");
    write_all_deadline(stream, req.as_bytes(), deadline)?;

    let (head, tail) = read_http_headers(stream, deadline, "HTTP CONNECT")?;
    let status = parse_http_status_line(&head)?;
    if status != 200 {
        return Err(format!("HTTP CONNECT rejected (status {status})"));
    }
    Ok((format!("HTTP/1.1 {status}"), tail))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BodyFraming {
    ContentLength(usize),
    Chunked,
    Eof,
}

fn parse_response_framing(head: &[u8]) -> Result<BodyFraming, String> {
    let first_line_end = head
        .windows(2)
        .position(|w| w == b"\r\n")
        .unwrap_or(head.len());
    let rest = if first_line_end + 2 <= head.len() {
        &head[first_line_end + 2..]
    } else {
        &[]
    };

    let mut content_length: Option<usize> = None;
    let mut is_chunked = false;

    for line in rest.split(|&b| b == b'\n') {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if line.is_empty() {
            continue;
        }
        if line.contains(&b'\r') {
            return Err("malformed HTTP response header (bare CR)".into());
        }
        let Some(colon) = line.iter().position(|&b| b == b':') else {
            return Err("malformed HTTP response header".into());
        };
        let name = std::str::from_utf8(&line[..colon])
            .map_err(|_| "non-UTF-8 HTTP response header name".to_string())?
            .trim();
        let value = std::str::from_utf8(&line[colon + 1..])
            .map_err(|_| "non-UTF-8 HTTP response header value".to_string())?
            .trim();

        if name.eq_ignore_ascii_case("transfer-encoding") {
            let codings: Vec<String> = value
                .split(',')
                .map(|c| c.trim().to_ascii_lowercase())
                .filter(|c| !c.is_empty())
                .collect();
            if codings.len() != 1 || codings[0] != "chunked" || is_chunked {
                return Err("unsupported HTTP Transfer-Encoding".into());
            }
            is_chunked = true;
        } else if name.eq_ignore_ascii_case("content-length") {
            if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
                return Err("invalid Content-Length header".into());
            }
            let parsed = value
                .parse::<usize>()
                .map_err(|_| "Content-Length out of range".to_string())?;
            if let Some(prev) = content_length {
                if prev != parsed {
                    return Err("conflicting Content-Length headers".into());
                }
            }
            content_length = Some(parsed);
        }
    }

    if is_chunked && content_length.is_some() {
        return Err("ambiguous HTTP framing (both Transfer-Encoding and Content-Length)".into());
    }
    if is_chunked {
        return Ok(BodyFraming::Chunked);
    }
    if let Some(cl) = content_length {
        if cl > EXIT_IP_BODY_LIMIT {
            return Err(format!(
                "exit IP response body ({cl} bytes) exceeds {EXIT_IP_BODY_LIMIT}-byte limit"
            ));
        }
        return Ok(BodyFraming::ContentLength(cl));
    }
    Ok(BodyFraming::Eof)
}

fn read_more<S: DeadlineStream>(
    stream: &mut S,
    buf: &mut Vec<u8>,
    max_chunk: usize,
    deadline: Instant,
) -> Result<usize, String> {
    let mut tmp = [0u8; 2048];
    let want = max_chunk.min(tmp.len()).max(1);
    loop {
        stream.apply_read_deadline(deadline)?;
        match stream.read(&mut tmp[..want]) {
            Ok(n) => {
                buf.extend_from_slice(&tmp[..n]);
                return Ok(n);
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
                ) =>
            {
                return Err("exit IP response timed out".into());
            }
            Err(e) => return Err(format!("exit IP response read error: {e}")),
        }
    }
}

fn read_chunked_body<S: DeadlineStream>(
    stream: &mut S,
    initial: Vec<u8>,
    deadline: Instant,
) -> Result<Vec<u8>, String> {
    let mut raw = initial;
    let mut pos = 0usize;
    let mut out = Vec::new();

    loop {
        // 1. Read chunk-size line terminated by \r\n (strictly bounded to MAX_CHUNK_LINE_LEN before \r\n)
        let line_end = loop {
            let avail = raw.len() - pos;
            let search_len = avail.min(MAX_CHUNK_LINE_LEN + 2);
            if let Some(rel) = raw[pos..pos + search_len]
                .windows(2)
                .position(|w| w == b"\r\n")
            {
                break pos + rel;
            }
            if avail >= MAX_CHUNK_LINE_LEN + 2 {
                return Err("malformed chunked response (chunk-size line too long)".into());
            }
            if read_more(stream, &mut raw, 512, deadline)? == 0 {
                return Err("truncated chunked HTTP response".into());
            }
        };

        let size_line = &raw[pos..line_end];
        let hex_part = size_line.split(|&b| b == b';').next().unwrap_or(&[]);
        let hex_str = std::str::from_utf8(hex_part)
            .map_err(|_| "invalid chunk size encoding".to_string())?
            .trim();
        if hex_str.is_empty() || !hex_str.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("invalid HTTP chunk size".into());
        }
        let chunk_size = usize::from_str_radix(hex_str, 16)
            .map_err(|_| "HTTP chunk size overflow".to_string())?;
        pos = line_end + 2;

        if chunk_size == 0 {
            // Read trailer section until empty line (\r\n or ...\r\n\r\n), strictly bounded by HTTP_HEADER_LIMIT.
            let trailer_start = pos;
            loop {
                let rem = &raw[trailer_start..];
                let search_len = rem.len().min(HTTP_HEADER_LIMIT);
                let window = &rem[..search_len];
                if window.starts_with(b"\r\n") {
                    return Ok(out);
                }
                if window.windows(4).any(|w| w == b"\r\n\r\n") {
                    return Ok(out);
                }
                if rem.len() >= HTTP_HEADER_LIMIT {
                    return Err("HTTP chunked trailer exceeds limit".into());
                }
                if read_more(stream, &mut raw, 512, deadline)? == 0 {
                    return Err("truncated HTTP chunked trailer".into());
                }
            }
        }

        if out.len().saturating_add(chunk_size) > EXIT_IP_BODY_LIMIT {
            return Err(format!(
                "chunked exit IP response exceeds {EXIT_IP_BODY_LIMIT}-byte limit"
            ));
        }

        // 2. Ensure chunk_size + trailing \r\n bytes are available
        let need = chunk_size + 2;
        while raw.len() - pos < need {
            let missing = need - (raw.len() - pos);
            if read_more(stream, &mut raw, missing.min(2048), deadline)? == 0 {
                return Err("truncated HTTP chunked body".into());
            }
        }
        if &raw[pos + chunk_size..pos + chunk_size + 2] != b"\r\n" {
            return Err("malformed HTTP chunk terminator".into());
        }
        out.extend_from_slice(&raw[pos..pos + chunk_size]);
        pos += need;

        // Periodically compact consumed prefix so `raw` stays bounded.
        if pos >= 4096 {
            raw.drain(0..pos);
            pos = 0;
        }
    }
}

fn read_http_get_body<S: DeadlineStream>(
    stream: &mut S,
    deadline: Instant,
) -> Result<Vec<u8>, String> {
    let (head, tail) = read_http_headers(stream, deadline, "Exit IP HTTP")?;
    let status = parse_http_status_line(&head)?;
    if (300..=399).contains(&status) {
        return Err(format!(
            "Exit IP endpoint returned redirect (HTTP {status}); redirects are not followed"
        ));
    }
    if status != 200 {
        return Err(format!("Exit IP endpoint returned HTTP {status}"));
    }

    match parse_response_framing(&head)? {
        BodyFraming::ContentLength(cl) => {
            let mut body = tail;
            if body.len() > cl {
                body.truncate(cl);
                return Ok(body);
            }
            while body.len() < cl {
                let missing = cl - body.len();
                if read_more(stream, &mut body, missing, deadline)? == 0 {
                    return Err(
                        "truncated exit IP response (incomplete Content-Length body)".into(),
                    );
                }
            }
            body.truncate(cl);
            Ok(body)
        }
        BodyFraming::Chunked => read_chunked_body(stream, tail, deadline),
        BodyFraming::Eof => {
            let mut body = tail;
            if body.len() > EXIT_IP_BODY_LIMIT {
                return Err(format!(
                    "exit IP response body exceeds {EXIT_IP_BODY_LIMIT}-byte limit"
                ));
            }
            loop {
                let n = read_more(stream, &mut body, 2048, deadline)?;
                if body.len() > EXIT_IP_BODY_LIMIT {
                    return Err(format!(
                        "exit IP response body exceeds {EXIT_IP_BODY_LIMIT}-byte limit"
                    ));
                }
                if n == 0 {
                    return Ok(body);
                }
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedExitUrl {
    scheme: String,
    host: String,
    port: u16,
    path_and_query: String,
}

impl ParsedExitUrl {
    fn host_header(&self) -> String {
        let host_fmt = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        let default_port = if self.scheme == "https" { 443 } else { 80 };
        if self.port == default_port {
            host_fmt
        } else {
            format!("{host_fmt}:{}", self.port)
        }
    }

    /// Endpoint label safe for user-facing errors (omits query parameters that may hold tokens).
    fn redacted_url(&self) -> String {
        let path_only = self.path_and_query.split('?').next().unwrap_or("/");
        format!("{}://{}{}", self.scheme, self.host_header(), path_only)
    }
}

fn parse_exit_ip_url(raw: &str) -> Result<ParsedExitUrl, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("Exit IP endpoint URL is empty.".into());
    }
    if trimmed.bytes().any(|b| b < 0x20 || b == 0x7F || b == b' ') {
        return Err(
            "Exit IP endpoint URL contains invalid whitespace or control characters.".into(),
        );
    }
    let (scheme, rest, default_port) = if let Some(r) = trimmed.strip_prefix("http://") {
        ("http".to_string(), r, 80u16)
    } else if let Some(r) = trimmed.strip_prefix("https://") {
        ("https".to_string(), r, 443u16)
    } else if trimmed.contains("://") {
        let sch = trimmed.split("://").next().unwrap_or("");
        return Err(format!(
            "Unsupported exit IP URL scheme '{sch}'. Use http:// or https://."
        ));
    } else {
        return Err(
            "Exit IP endpoint URL must include an explicit http:// or https:// scheme.".into(),
        );
    };

    // Split authority from path/query/fragment without dropping query parameters.
    let split_idx = rest
        .find(|c| c == '/' || c == '?' || c == '#')
        .unwrap_or(rest.len());
    let authority = &rest[..split_idx];
    let tail = &rest[split_idx..];
    let tail_no_frag = tail.split('#').next().unwrap_or("");
    let path_and_query = if tail_no_frag.is_empty() {
        "/".to_string()
    } else if tail_no_frag.starts_with('?') {
        format!("/{tail_no_frag}")
    } else {
        tail_no_frag.to_string()
    };

    if authority.is_empty() || authority.contains('@') {
        return Err("Exit IP endpoint URL has an invalid authority.".into());
    }

    let (host, port) = if let Some(after_lb) = authority.strip_prefix('[') {
        let Some(rb) = after_lb.find(']') else {
            return Err("Unclosed IPv6 literal in exit IP endpoint URL.".into());
        };
        let ipv6 = &after_lb[..rb];
        if ipv6.is_empty() {
            return Err("Empty IPv6 literal in exit IP endpoint URL.".into());
        }
        let rem = &after_lb[rb + 1..];
        if rem.is_empty() {
            (ipv6.to_string(), default_port)
        } else if let Some(ps) = rem.strip_prefix(':') {
            let p = ps
                .parse::<u16>()
                .ok()
                .filter(|&v| v > 0)
                .ok_or_else(|| format!("Invalid port '{ps}' in exit IP endpoint URL."))?;
            (ipv6.to_string(), p)
        } else {
            return Err(
                "Invalid trailing characters after IPv6 literal in exit IP endpoint URL.".into(),
            );
        }
    } else if let Some((h, ps)) = authority.rsplit_once(':') {
        if h.is_empty() || h.contains(':') {
            return Err(
                "IPv6 literals in exit IP endpoint URL must be enclosed in brackets.".into(),
            );
        }
        let p = ps
            .parse::<u16>()
            .ok()
            .filter(|&v| v > 0)
            .ok_or_else(|| format!("Invalid port '{ps}' in exit IP endpoint URL."))?;
        (h.to_string(), p)
    } else {
        (authority.to_string(), default_port)
    };

    if host.is_empty() {
        return Err("Exit IP endpoint URL is missing host.".into());
    }

    Ok(ParsedExitUrl {
        scheme,
        host,
        port,
        path_and_query,
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ExitIpOutcome {
    Found(String, Option<String>),
    Failed(String),
}

fn default_tls_client_config() -> Result<Arc<ClientConfig>, String> {
    static CONFIG: OnceLock<Result<Arc<ClientConfig>, String>> = OnceLock::new();
    CONFIG
        .get_or_init(|| {
            let mut roots = RootCertStore::empty();
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            let native = rustls_native_certs::load_native_certs();
            if !native.certs.is_empty() {
                let _ = roots.add_parsable_certificates(native.certs);
            }
            build_tls_client_config(roots)
        })
        .clone()
}

fn ring_crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    // Use `ring` explicitly to avoid CMake/NASM build toolchains required by `aws-lc-rs` on Windows/Linux CI.
    #[allow(deprecated)]
    let provider = rustls::crypto::ring::default_provider();
    Arc::new(provider)
}

fn build_tls_client_config(roots: RootCertStore) -> Result<Arc<ClientConfig>, String> {
    let provider = ring_crypto_provider();
    let mut cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("Failed to initialize TLS protocol versions: {e}"))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    // Our exit-IP reader speaks HTTP/1.1; request HTTP/1.1 via ALPN so CDNs do not negotiate HTTP/2.
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(cfg))
}

struct TlsDeadlineStream<S: DeadlineStream> {
    inner: StreamOwned<ClientConnection, S>,
}

impl<S: DeadlineStream> Read for TlsDeadlineStream<S> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.inner.read(buf)
    }
}

impl<S: DeadlineStream> Write for TlsDeadlineStream<S> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.inner.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

impl<S: DeadlineStream> DeadlineStream for TlsDeadlineStream<S> {
    fn apply_read_deadline(&self, deadline: Instant) -> Result<(), String> {
        self.inner.sock.apply_read_deadline(deadline)
    }

    fn apply_write_deadline(&self, deadline: Instant) -> Result<(), String> {
        self.inner.sock.apply_write_deadline(deadline)
    }
}

fn complete_tls_handshake<S: DeadlineStream>(
    stream: &mut TlsDeadlineStream<S>,
    deadline: Instant,
    redacted_url: &str,
) -> Result<(), String> {
    while stream.inner.conn.is_handshaking() {
        stream.inner.sock.apply_read_deadline(deadline)?;
        stream.inner.sock.apply_write_deadline(deadline)?;
        match stream.inner.conn.complete_io(&mut stream.inner.sock) {
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
                ) =>
            {
                return Err(format!("TLS handshake timed out for '{redacted_url}'."));
            }
            Err(e) => {
                return Err(format!(
                    "TLS handshake/certificate verification failed for '{redacted_url}': {e}"
                ));
            }
        }
    }
    Ok(())
}

fn execute_exit_ip_get<S: DeadlineStream>(
    mut stream: S,
    parsed: &ParsedExitUrl,
    deadline: Instant,
) -> ExitIpOutcome {
    let req = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: ProxyVane/0.1.0\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n",
        parsed.path_and_query,
        parsed.host_header()
    );
    if let Err(e) = write_all_deadline(&mut stream, req.as_bytes(), deadline) {
        return ExitIpOutcome::Failed(format!("Failed sending exit IP request: {e}"));
    }
    let body = match read_http_get_body(&mut stream, deadline) {
        Ok(b) => b,
        Err(e) => return ExitIpOutcome::Failed(e),
    };
    parse_exit_ip_json_body(&body)
}

fn send_exit_ip_over_tunnel<S: DeadlineStream>(
    tunnel: S,
    parsed: &ParsedExitUrl,
    tls_config: Option<Arc<ClientConfig>>,
    deadline: Instant,
) -> ExitIpOutcome {
    if parsed.scheme == "https" {
        let redacted = parsed.redacted_url();
        let cfg = match tls_config {
            Some(c) => c,
            None => match default_tls_client_config() {
                Ok(c) => c,
                Err(e) => return ExitIpOutcome::Failed(e),
            },
        };
        let server_name = match ServerName::try_from(parsed.host.clone()) {
            Ok(name) => name,
            Err(_) => {
                return ExitIpOutcome::Failed(format!(
                    "Invalid TLS server name for '{redacted}'."
                ));
            }
        };
        let conn = match ClientConnection::new(cfg, server_name) {
            Ok(c) => c,
            Err(e) => {
                return ExitIpOutcome::Failed(format!(
                    "Failed to start TLS connection for '{redacted}': {e}"
                ));
            }
        };
        let mut tls_stream = TlsDeadlineStream {
            inner: StreamOwned::new(conn, tunnel),
        };
        if let Err(e) = complete_tls_handshake(&mut tls_stream, deadline, &redacted) {
            return ExitIpOutcome::Failed(e);
        }
        execute_exit_ip_get(tls_stream, parsed, deadline)
    } else {
        execute_exit_ip_get(tunnel, parsed, deadline)
    }
}

fn parse_exit_ip_json_body(body: &[u8]) -> ExitIpOutcome {
    let body_str = match std::str::from_utf8(body) {
        Ok(s) => s.trim(),
        Err(_) => return ExitIpOutcome::Failed("Exit IP response body is not valid UTF-8.".into()),
    };
    let json: serde_json::Value = match serde_json::from_str(body_str) {
        Ok(v) => v,
        Err(_) => {
            return ExitIpOutcome::Failed("Exit IP endpoint did not return valid JSON.".into())
        }
    };
    let Some(raw_ip) = json
        .get("ip")
        .or_else(|| json.get("query"))
        .and_then(|v| v.as_str())
    else {
        return ExitIpOutcome::Failed("Exit IP JSON response missing 'ip' field.".into());
    };
    let Ok(valid_ip) = raw_ip.parse::<IpAddr>() else {
        return ExitIpOutcome::Failed(
            "Exit IP JSON response contains an invalid IP address.".into(),
        );
    };
    let code = json
        .get("country_code")
        .or_else(|| json.get("countryCode"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .unwrap_or("");
    let country = json
        .get("country")
        .or_else(|| json.get("regionName"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .unwrap_or("");
    let region = if !country.is_empty() && !code.is_empty() && country != code {
        Some(format!("{} {}", country, code))
    } else if !country.is_empty() {
        Some(country.to_string())
    } else if !code.is_empty() {
        Some(code.to_string())
    } else {
        None
    };
    ExitIpOutcome::Found(valid_ip.to_string(), region)
}

fn fetch_exit_ip_over_stream_with_tls<S: DeadlineStream>(
    mut stream: S,
    config: &ProxyConfig,
    parsed: &ParsedExitUrl,
    tls_config: Option<Arc<ClientConfig>>,
    deadline: Instant,
) -> ExitIpOutcome {
    let has_auth = !config.username.is_empty() && !config.password.is_empty();
    let tail = if config.proxy_type.eq_ignore_ascii_case("socks5") {
        let conn_res = socks5_handshake(&mut stream, config, has_auth, deadline)
            .and_then(|_| socks5_connect(&mut stream, &parsed.host, parsed.port, deadline));
        if let Err(e) = conn_res {
            return ExitIpOutcome::Failed(e);
        }
        Vec::new()
    } else {
        match http_connect(&mut stream, config, &parsed.host, parsed.port, deadline) {
            Ok((_status, leftover)) => leftover,
            Err(e) => return ExitIpOutcome::Failed(e),
        }
    };

    let tunnel = PrefixedStream::new(tail, stream);
    send_exit_ip_over_tunnel(tunnel, parsed, tls_config, deadline)
}

#[cfg(test)]
fn fetch_exit_ip_over_stream<S: DeadlineStream>(
    stream: S,
    config: &ProxyConfig,
    parsed: &ParsedExitUrl,
    deadline: Instant,
) -> ExitIpOutcome {
    fetch_exit_ip_over_stream_with_tls(stream, config, parsed, None, deadline)
}

// Exit IP lookup via proxy: strictly preserves scheme, host, port, and path+query.
// Uses verified TLS for https:// endpoints and never silently downgrades to plain HTTP.
fn fetch_exit_ip_via_proxy(config: &ProxyConfig, endpoint: &str) -> ExitIpOutcome {
    fetch_exit_ip_via_proxy_with_tls(config, endpoint, None)
}

fn fetch_exit_ip_via_proxy_with_tls(
    config: &ProxyConfig,
    endpoint: &str,
    tls_config: Option<Arc<ClientConfig>>,
) -> ExitIpOutcome {
    let parsed = match parse_exit_ip_url(endpoint) {
        Ok(p) => p,
        Err(e) => return ExitIpOutcome::Failed(e),
    };

    let deadline = Instant::now() + EXIT_IP_TOTAL_TIMEOUT;
    let (stream, _) = match open_tcp_deadline(&config.host, config.port, deadline) {
        Some(pair) => pair,
        None => {
            return ExitIpOutcome::Failed(format!(
                "Could not connect to proxy {}:{} for exit IP check.",
                config.host, config.port
            ))
        }
    };
    fetch_exit_ip_over_stream_with_tls(stream, config, &parsed, tls_config, deadline)
}

fn fetch_exit_ip_via_chain(hops: &[ProxyConfig], endpoint: &str) -> ExitIpOutcome {
    fetch_exit_ip_via_chain_with_tls(hops, endpoint, None)
}

fn fetch_exit_ip_via_chain_with_tls(
    hops: &[ProxyConfig],
    endpoint: &str,
    tls_config: Option<Arc<ClientConfig>>,
) -> ExitIpOutcome {
    let parsed = match parse_exit_ip_url(endpoint) {
        Ok(parsed) => parsed,
        Err(error) => return ExitIpOutcome::Failed(error),
    };
    let deadline = Instant::now() + EXIT_IP_TOTAL_TIMEOUT;
    let (stream, _) =
        match open_proxy_chain(hops, &parsed.host, parsed.port, EXIT_IP_TOTAL_TIMEOUT) {
            Ok(connected) => connected,
            Err(reason) => {
                return ExitIpOutcome::Failed(format!(
                    "Could not establish proxy chain for exit IP check: {reason}"
                ));
            }
        };
    send_exit_ip_over_tunnel(stream, &parsed, tls_config, deadline)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    #[test]
    fn resolver_time_is_charged_before_connect() {
        let start = Instant::now();
        let deadline = start + Duration::from_secs(5);
        assert_eq!(
            connect_budget(deadline, start + Duration::from_secs(4)),
            Some(Duration::from_secs(1))
        );
        assert_eq!(connect_budget(deadline, deadline), None);
        assert_eq!(
            connect_budget(deadline, deadline + Duration::from_secs(1)),
            None
        );
    }

    fn dummy_proxy() -> ProxyConfig {
        ProxyConfig {
            id: "p1".into(),
            name: "Test".into(),
            proxy_type: "socks5".into(),
            host: "127.0.0.1".into(),
            port: 1,
            username: String::new(),
            password: String::new(),
            send_domain: true,
            chain: None,
            health: None,
        }
    }

    #[test]
    fn parse_exit_url_preserves_scheme_host_port_and_query() {
        let u =
            parse_exit_ip_url("http://ip.example.com:8080/geo?format=json&full=1#ignored").unwrap();
        assert_eq!(u.scheme, "http");
        assert_eq!(u.host, "ip.example.com");
        assert_eq!(u.port, 8080);
        assert_eq!(u.path_and_query, "/geo?format=json&full=1");
        assert_eq!(u.host_header(), "ip.example.com:8080");

        let v6 = parse_exit_ip_url("http://[::1]:9090/ip").unwrap();
        assert_eq!(v6.host, "::1");
        assert_eq!(v6.port, 9090);
        assert_eq!(v6.host_header(), "[::1]:9090");

        let https = parse_exit_ip_url("https://api.ip.sb:8443/geoip?lang=en").unwrap();
        assert_eq!(https.scheme, "https");
        assert_eq!(https.host, "api.ip.sb");
        assert_eq!(https.port, 8443);
        assert_eq!(https.path_and_query, "/geoip?lang=en");
    }

    #[test]
    fn parse_exit_url_rejects_malformed_and_crlf() {
        assert!(parse_exit_ip_url("").is_err());
        assert!(parse_exit_ip_url("ftp://example.com/ip").is_err());
        assert!(parse_exit_ip_url("example.com/ip").is_err());
        assert!(parse_exit_ip_url("http://example.com/ip\r\nX-Evil: 1").is_err());
        assert!(parse_exit_ip_url("http://::1/ip").is_err());
        assert!(parse_exit_ip_url("http://example.com:0/ip").is_err());
        assert!(parse_exit_ip_url("http://user:pass@example.com/ip").is_err());
    }

    fn spawn_fake_https_exit_ip_server(
        subject_alt_names: Vec<String>,
        response_json: &'static str,
    ) -> (
        u16,
        rustls::pki_types::CertificateDer<'static>,
        std::thread::JoinHandle<()>,
    ) {
        let cert = rcgen::generate_simple_self_signed(subject_alt_names).unwrap();
        let cert_der = cert.cert.der().clone();
        let key_der = rustls::pki_types::PrivateKeyDer::Pkcs8(
            rustls::pki_types::PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der()),
        );
        let provider = ring_crypto_provider();
        let server_cfg = Arc::new(
            rustls::ServerConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(vec![cert_der.clone()], key_der)
                .unwrap(),
        );
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = std::thread::spawn(move || {
            let (tcp, _) = listener.accept().unwrap();
            let _ = tcp.set_read_timeout(Some(Duration::from_secs(3)));
            let _ = tcp.set_write_timeout(Some(Duration::from_secs(3)));
            let conn = rustls::ServerConnection::new(server_cfg).unwrap();
            let mut tls = rustls::StreamOwned::new(conn, tcp);
            let mut buf = Vec::new();
            let mut tmp = [0u8; 512];
            while !buf.ends_with(b"\r\n\r\n") {
                match tls.read(&mut tmp) {
                    Ok(0) | Err(_) => return,
                    Ok(n) => buf.extend_from_slice(&tmp[..n]),
                }
            }
            let req = String::from_utf8_lossy(&buf);
            assert!(req.starts_with("GET /geoip"), "unexpected request: {req}");
            assert!(req.contains("User-Agent: ProxyVane/0.1.0"), "req={req}");
            let reply = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                response_json.len(),
                response_json
            );
            let _ = tls.write_all(reply.as_bytes());
            let _ = tls.flush();
            tls.conn.send_close_notify();
            let _ = tls.conn.write_tls(&mut tls.sock);
        });
        (port, cert_der, handle)
    }

    fn spawn_fake_socks5_proxy(
        id: &str,
    ) -> (
        ProxyConfig,
        Arc<std::sync::Mutex<Vec<String>>>,
        std::thread::JoinHandle<()>,
    ) {
        use std::sync::Mutex;

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let targets = Arc::new(Mutex::new(Vec::new()));
        let recorded = Arc::clone(&targets);
        let handle = std::thread::spawn(move || {
            let (mut client, _) = listener.accept().unwrap();
            client.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            // Greeting: 05 nmethods ...
            let mut hdr = [0u8; 2];
            client.read_exact(&mut hdr).unwrap();
            let mut methods = vec![0u8; hdr[1] as usize];
            client.read_exact(&mut methods).unwrap();
            client.write_all(&[0x05, 0x00]).unwrap();
            // CONNECT: 05 01 00 atyp ...
            let mut req = [0u8; 4];
            client.read_exact(&mut req).unwrap();
            let host = match req[3] {
                0x01 => {
                    let mut a = [0u8; 4];
                    client.read_exact(&mut a).unwrap();
                    format!("{}.{}.{}.{}", a[0], a[1], a[2], a[3])
                }
                0x03 => {
                    let mut len = [0u8; 1];
                    client.read_exact(&mut len).unwrap();
                    let mut domain = vec![0u8; len[0] as usize];
                    client.read_exact(&mut domain).unwrap();
                    String::from_utf8(domain).unwrap()
                }
                other => panic!("unexpected atyp {other}"),
            };
            let mut p = [0u8; 2];
            client.read_exact(&mut p).unwrap();
            let dst_port = u16::from_be_bytes(p);
            let target = format!("{host}:{dst_port}");
            recorded.lock().unwrap().push(target.clone());
            let mut upstream = TcpStream::connect(target).unwrap();
            client
                .write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
                .unwrap();
            let mut client_reader = client.try_clone().unwrap();
            let mut upstream_writer = upstream.try_clone().unwrap();
            let forward = std::thread::spawn(move || {
                let _ = io::copy(&mut client_reader, &mut upstream_writer);
            });
            let _ = io::copy(&mut upstream, &mut client);
            let _ = forward.join();
        });
        let cfg = ProxyConfig {
            id: id.into(),
            name: id.into(),
            proxy_type: "socks5".into(),
            host: "127.0.0.1".into(),
            port,
            username: String::new(),
            password: String::new(),
            send_domain: true,
            chain: None,
            health: None,
        };
        (cfg, targets, handle)
    }

    #[test]
    fn https_exit_ip_succeeds_with_verified_tls_over_socks5_http_and_chain() {
        let json = r#"{"ip":"203.0.113.42","country":"Japan","country_code":"JP"}"#;

        // 1. HTTPS over SOCKS5 with trusted certificate
        let (tls_port, cert_der, tls_server) =
            spawn_fake_https_exit_ip_server(vec!["127.0.0.1".into()], json);
        let mut roots = RootCertStore::empty();
        roots.add(cert_der).unwrap();
        let tls_cfg = build_tls_client_config(roots).unwrap();
        let (socks_proxy, targets, socks_server) = spawn_fake_socks5_proxy("s5");
        let url = format!("https://127.0.0.1:{tls_port}/geoip?lang=en");
        match fetch_exit_ip_via_proxy_with_tls(&socks_proxy, &url, Some(tls_cfg)) {
            ExitIpOutcome::Found(ip, region) => {
                assert_eq!(ip, "203.0.113.42");
                assert_eq!(region.as_deref(), Some("Japan JP"));
            }
            other => panic!("expected Found over SOCKS5+TLS, got {other:?}"),
        }
        assert_eq!(
            targets.lock().unwrap().as_slice(),
            &[format!("127.0.0.1:{tls_port}")]
        );
        socks_server.join().unwrap();
        tls_server.join().unwrap();

        // 2. HTTPS over HTTP CONNECT with trusted certificate
        let (tls_port2, cert_der2, tls_server2) =
            spawn_fake_https_exit_ip_server(vec!["127.0.0.1".into()], json);
        let mut roots2 = RootCertStore::empty();
        roots2.add(cert_der2).unwrap();
        let tls_cfg2 = build_tls_client_config(roots2).unwrap();
        let (http_proxy, http_targets, http_server) =
            spawn_fake_http_proxy("http1", FakeHttpProxyBehavior::Tunnel);
        let url2 = format!("https://127.0.0.1:{tls_port2}/geoip");
        match fetch_exit_ip_via_proxy_with_tls(&http_proxy, &url2, Some(tls_cfg2)) {
            ExitIpOutcome::Found(ip, region) => {
                assert_eq!(ip, "203.0.113.42");
                assert_eq!(region.as_deref(), Some("Japan JP"));
            }
            other => panic!("expected Found over HTTP CONNECT+TLS, got {other:?}"),
        }
        assert_eq!(
            http_targets.lock().unwrap().as_slice(),
            &[format!("127.0.0.1:{tls_port2}")]
        );
        http_server.join().unwrap();
        tls_server2.join().unwrap();

        // 3. HTTPS over 2-hop proxy chain with trusted certificate
        let (tls_port3, cert_der3, tls_server3) =
            spawn_fake_https_exit_ip_server(vec!["127.0.0.1".into()], json);
        let mut roots3 = RootCertStore::empty();
        roots3.add(cert_der3).unwrap();
        let tls_cfg3 = build_tls_client_config(roots3).unwrap();
        let (hop2, _, hop2_server) = spawn_fake_http_proxy("hop2", FakeHttpProxyBehavior::Tunnel);
        let (hop1, _, hop1_server) = spawn_fake_http_proxy("hop1", FakeHttpProxyBehavior::Tunnel);
        let url3 = format!("https://127.0.0.1:{tls_port3}/geoip");
        match fetch_exit_ip_via_chain_with_tls(&[hop1, hop2], &url3, Some(tls_cfg3)) {
            ExitIpOutcome::Found(ip, region) => {
                assert_eq!(ip, "203.0.113.42");
                assert_eq!(region.as_deref(), Some("Japan JP"));
            }
            other => panic!("expected Found over Chain+TLS, got {other:?}"),
        }
        hop1_server.join().unwrap();
        hop2_server.join().unwrap();
        tls_server3.join().unwrap();
    }

    #[test]
    fn https_exit_ip_rejects_untrusted_cert_and_redacts_query_without_downgrade() {
        let json = r#"{"ip":"203.0.113.42"}"#;
        let (tls_port, _self_signed_cert, tls_server) =
            spawn_fake_https_exit_ip_server(vec!["127.0.0.1".into()], json);
        let (http_proxy, _, http_server) =
            spawn_fake_http_proxy("http-untrusted", FakeHttpProxyBehavior::Tunnel);

        // Use default public roots (does NOT trust self-signed cert) — must fail TLS verification
        // and redact the query token without downgrading to plain HTTP.
        let url = format!("https://127.0.0.1:{tls_port}/geoip?token=topsecret");
        match fetch_exit_ip_via_proxy(&http_proxy, &url) {
            ExitIpOutcome::Failed(msg) => {
                assert!(msg.contains("TLS"), "msg={msg}");
                assert!(msg.contains(&format!("https://127.0.0.1:{tls_port}/geoip")), "msg={msg}");
                assert!(!msg.contains("topsecret"), "query token leaked: {msg}");
                assert!(!msg.contains("chain-secret"), "proxy password leaked: {msg}");
            }
            other => panic!("expected TLS verification failure, got {other:?}"),
        }
        let _ = http_server.join();
        let _ = tls_server.join();

        // Hostname/IP mismatch must also be rejected even when the cert is in the root store
        let (tls_port2, cert_for_other_host, tls_server2) =
            spawn_fake_https_exit_ip_server(vec!["other.example.test".into()], json);
        let mut roots = RootCertStore::empty();
        roots.add(cert_for_other_host).unwrap();
        let tls_cfg = build_tls_client_config(roots).unwrap();
        let (http_proxy2, _, http_server2) =
            spawn_fake_http_proxy("http-mismatch", FakeHttpProxyBehavior::Tunnel);
        let url2 = format!("https://127.0.0.1:{tls_port2}/geoip");
        match fetch_exit_ip_via_proxy_with_tls(&http_proxy2, &url2, Some(tls_cfg)) {
            ExitIpOutcome::Failed(msg) => {
                assert!(msg.contains("TLS"), "msg={msg}");
            }
            other => panic!("expected TLS hostname mismatch failure, got {other:?}"),
        }
        let _ = http_server2.join();
        let _ = tls_server2.join();
    }

    struct MockStream {
        chunks: std::collections::VecDeque<io::Result<Vec<u8>>>,
        written: Vec<u8>,
        max_write_chunk: Option<usize>,
        read_deadline_checks: std::cell::Cell<usize>,
        write_deadline_checks: std::cell::Cell<usize>,
        fail_read_deadline_on_call: Option<usize>,
        fail_write_deadline_on_call: Option<usize>,
        fail_set_timeout_msg: Option<&'static str>,
    }

    impl MockStream {
        fn from_chunks(chunks: &[&[u8]]) -> Self {
            Self {
                chunks: chunks.iter().map(|c| Ok(c.to_vec())).collect(),
                written: Vec::new(),
                max_write_chunk: None,
                read_deadline_checks: std::cell::Cell::new(0),
                write_deadline_checks: std::cell::Cell::new(0),
                fail_read_deadline_on_call: None,
                fail_write_deadline_on_call: None,
                fail_set_timeout_msg: None,
            }
        }
        fn with_error(chunks: &[&[u8]], err_kind: io::ErrorKind) -> Self {
            let mut q: std::collections::VecDeque<io::Result<Vec<u8>>> =
                chunks.iter().map(|c| Ok(c.to_vec())).collect();
            q.push_back(Err(io::Error::new(err_kind, "injected io error")));
            Self {
                chunks: q,
                written: Vec::new(),
                max_write_chunk: None,
                read_deadline_checks: std::cell::Cell::new(0),
                write_deadline_checks: std::cell::Cell::new(0),
                fail_read_deadline_on_call: None,
                fail_write_deadline_on_call: None,
                fail_set_timeout_msg: None,
            }
        }
    }

    impl Read for MockStream {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            while let Some(front) = self.chunks.pop_front() {
                match front {
                    Ok(mut v) => {
                        if v.is_empty() {
                            return Ok(0);
                        }
                        let n = v.len().min(buf.len());
                        buf[..n].copy_from_slice(&v[..n]);
                        if n < v.len() {
                            self.chunks.push_front(Ok(v.split_off(n)));
                        }
                        return Ok(n);
                    }
                    Err(e) => return Err(e),
                }
            }
            Ok(0)
        }
    }

    impl Write for MockStream {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            let n = match self.max_write_chunk {
                Some(lim) => buf.len().min(lim.max(1)),
                None => buf.len(),
            };
            self.written.extend_from_slice(&buf[..n]);
            Ok(n)
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl DeadlineStream for MockStream {
        fn apply_read_deadline(&self, deadline: Instant) -> Result<(), String> {
            let n = self.read_deadline_checks.get() + 1;
            self.read_deadline_checks.set(n);
            if let Some(msg) = self.fail_set_timeout_msg {
                return Err(msg.into());
            }
            if self.fail_read_deadline_on_call == Some(n) || Instant::now() >= deadline {
                return Err("request timed out".into());
            }
            Ok(())
        }

        fn apply_write_deadline(&self, deadline: Instant) -> Result<(), String> {
            let n = self.write_deadline_checks.get() + 1;
            self.write_deadline_checks.set(n);
            if let Some(msg) = self.fail_set_timeout_msg {
                return Err(msg.into());
            }
            if self.fail_write_deadline_on_call == Some(n) || Instant::now() >= deadline {
                return Err("request timed out".into());
            }
            Ok(())
        }
    }

    fn http_proxy_with_auth() -> ProxyConfig {
        ProxyConfig {
            id: "h1".into(),
            name: "HttpProxy".into(),
            proxy_type: "http".into(),
            host: "127.0.0.1".into(),
            port: 8080,
            username: "alice".into(),
            password: "super-secret-password".into(),
            send_domain: true,
            chain: None,
            health: None,
        }
    }

    #[test]
    fn http_connect_fragmented_preserves_tunnel_tail_and_rejects_407_with_200_and_oversized() {
        let cfg = http_proxy_with_auth();
        let deadline = Instant::now() + Duration::from_secs(5);

        // Fragmented across \r\n\r\n + coalesced origin HTTP response in tunnel tail
        let mut s = MockStream::from_chunks(&[
            b"HTTP/1.1 200 Connection established\r\nProxy-Agent: test\r\n\r",
            b"\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}",
        ]);
        let (line, tail) = http_connect(&mut s, &cfg, "example.com", 80, deadline).expect("200 ok");
        assert_eq!(line, "HTTP/1.1 200");
        assert_eq!(tail, b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}");

        // 407 containing "200" in header must be rejected without leaking Proxy-Authenticate or password
        let mut s407 = MockStream::from_chunks(&[
            b"HTTP/1.1 407 Proxy Auth Required\r\nProxy-Authenticate: Basic realm=\"secret-realm\"\r\nContent-Length: 200\r\n\r\n",
        ]);
        let err = http_connect(&mut s407, &cfg, "example.com", 80, deadline).unwrap_err();
        assert!(err.contains("407"), "err={err}");
        assert!(!err.contains("secret-realm"));
        assert!(!err.contains("super-secret-password"));

        // Non-200 201 and 2000 rejected under strict 200 policy
        let mut s201 = MockStream::from_chunks(&[b"HTTP/1.1 201 Created\r\n\r\n"]);
        assert!(http_connect(&mut s201, &cfg, "example.com", 80, deadline).is_err());
        let mut s2000 = MockStream::from_chunks(&[b"HTTP/1.1 2000 OK\r\n\r\n"]);
        assert!(http_connect(&mut s2000, &cfg, "example.com", 80, deadline).is_err());

        // Oversized CONNECT headers (>8192 bytes) rejected
        let mut big = b"HTTP/1.1 200 OK\r\nX-Pad: ".to_vec();
        big.resize(HTTP_HEADER_LIMIT + 16, b'a');
        let mut sbig = MockStream::from_chunks(&[&big]);
        assert!(http_connect(&mut sbig, &cfg, "example.com", 80, deadline).is_err());
    }

    #[test]
    fn socks5_connect_rejects_empty_and_over_255_byte_host() {
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut s = MockStream::from_chunks(&[]);
        assert!(socks5_connect(&mut s, "", 80, deadline).is_err());
        let long_host = "a".repeat(256);
        let err = socks5_connect(&mut s, &long_host, 80, deadline).unwrap_err();
        assert!(err.contains("256"));
        assert!(
            s.written.is_empty(),
            "must fail before writing truncated request"
        );
    }

    #[test]
    fn socks5_trickle_enforces_total_deadline_across_auth_connect_and_varlen_bound_addr() {
        let mut cfg = dummy_proxy();
        cfg.username = "alice".into();
        cfg.password = "super-secret-password".into();
        let deadline = Instant::now() + Duration::from_secs(5);

        // Full 1-byte-at-a-time SOCKS5 auth + CONNECT + ATYP=0x03 domain bound addr ("b.io":1080)
        // Greeting resp: 05 02; Auth resp: 01 00; Connect resp: 05 00 00 03 04 b . i o 04 38
        let wire: [&[u8]; 15] = [
            b"\x05", b"\x02", b"\x01", b"\x00", b"\x05", b"\x00", b"\x00", b"\x03", b"\x04", b"b",
            b".", b"i", b"o", b"\x04", b"\x38",
        ];
        let mut ok_stream = MockStream::from_chunks(&wire);
        ok_stream.max_write_chunk = Some(3);
        socks5_handshake(&mut ok_stream, &cfg, true, deadline).expect("auth trickle ok");
        socks5_connect(&mut ok_stream, "example.com", 80, deadline).expect("connect trickle ok");
        // Every single 1-byte partial read checked the deadline (15 reads total)
        assert_eq!(ok_stream.read_deadline_checks.get(), 15);
        // Partial writes + flush checked the write deadline repeatedly
        assert!(ok_stream.write_deadline_checks.get() >= 10);

        // Deadline expires mid-auth 2nd byte (3rd read call): must abort immediately
        let mut s_auth_to = MockStream::from_chunks(&wire);
        s_auth_to.fail_read_deadline_on_call = Some(3);
        let err = socks5_handshake(&mut s_auth_to, &cfg, true, deadline).unwrap_err();
        assert!(err.contains("timed out"), "err={err}");
        assert!(!err.contains("super-secret-password"));

        // Deadline expires mid variable-length ATYP=0x03 bound domain read (call #11, after 'b'):
        let mut s_bound_to = MockStream::from_chunks(&wire);
        s_bound_to.fail_read_deadline_on_call = Some(11);
        socks5_handshake(&mut s_bound_to, &cfg, true, deadline).expect("auth ok");
        let err = socks5_connect(&mut s_bound_to, "example.com", 80, deadline).unwrap_err();
        assert!(err.contains("timed out"), "err={err}");

        // Write deadline expires mid-auth write (with partial writes):
        let mut s_wr_to = MockStream::from_chunks(&wire);
        s_wr_to.max_write_chunk = Some(2);
        s_wr_to.fail_write_deadline_on_call = Some(4);
        let err = socks5_handshake(&mut s_wr_to, &cfg, true, deadline).unwrap_err();
        assert!(err.contains("timed out"), "err={err}");
        assert!(!err.contains("super-secret-password"));

        // UDP ASSOCIATE with ATYP=0x03 bound addr enforces read/write deadlines too
        let udp_wire: [&[u8]; 10] = [
            b"\x05", b"\x00", b"\x00", b"\x03", b"\x03", b"u", b"d", b"p", b"\x1f", b"\x90",
        ];
        let mut s_udp = MockStream::from_chunks(&udp_wire);
        assert_eq!(
            socks5_udp_associate(&mut s_udp, deadline).unwrap(),
            "udp:8080"
        );
        assert_eq!(s_udp.read_deadline_checks.get(), 10);

        let mut s_udp_to = MockStream::from_chunks(&udp_wire);
        s_udp_to.fail_read_deadline_on_call = Some(7);
        assert!(socks5_udp_associate(&mut s_udp_to, deadline)
            .unwrap_err()
            .contains("timed out"));
    }

    #[test]
    fn http_write_deadline_and_set_timeout_errors_propagate() {
        let cfg = http_proxy_with_auth();
        let deadline = Instant::now() + Duration::from_secs(5);
        let parsed = parse_exit_ip_url("http://ip.example.com/geo?token=topsecret").unwrap();

        // Partial write timeout during HTTP CONNECT request (must not leak credentials)
        let mut s_conn_wr = MockStream::from_chunks(&[b"HTTP/1.1 200 OK\r\n\r\n"]);
        s_conn_wr.max_write_chunk = Some(8);
        s_conn_wr.fail_write_deadline_on_call = Some(3);
        let err = http_connect(&mut s_conn_wr, &cfg, "example.com", 80, deadline).unwrap_err();
        assert!(err.contains("timed out"), "err={err}");
        assert!(!err.contains("super-secret-password"));

        // Partial write timeout during exit-IP GET write (after CONNECT succeeded); must not leak query token
        let mut s_get_wr = MockStream::from_chunks(&[b"HTTP/1.1 200 OK\r\n\r\n"]);
        s_get_wr.max_write_chunk = Some(32);
        // CONNECT write (~100 bytes / 32 = 4 writes + 1 flush = 5 write checks); fail on GET write check #7
        s_get_wr.fail_write_deadline_on_call = Some(7);
        match fetch_exit_ip_over_stream(s_get_wr, &cfg, &parsed, deadline) {
            ExitIpOutcome::Failed(msg) => {
                assert!(msg.contains("timed out"), "msg={msg}");
                assert!(!msg.contains("topsecret"));
                assert!(!msg.contains("super-secret-password"));
            }
            other => panic!("expected Failed, got {other:?}"),
        }

        // Underlying set_timeout failure propagates instead of being silently ignored
        let mut s_set_err = MockStream::from_chunks(&[b"\x05\x00"]);
        s_set_err.fail_set_timeout_msg = Some("failed to set socket write timeout: invalid");
        let err = socks5_handshake(&mut s_set_err, &dummy_proxy(), false, deadline).unwrap_err();
        assert!(err.contains("set socket write timeout"), "err={err}");
    }

    #[test]
    fn chunked_line_and_trailer_enforce_strict_limits_even_in_single_read() {
        let deadline = Instant::now() + Duration::from_secs(5);
        let body = br#"{"ip":"1.2.3.4"}"#;

        // 1. Exact MAX_CHUNK_LINE_LEN (128 bytes before \r\n) in a single chunk -> PASS
        let mut exact_line = format!("{:x};", body.len()).into_bytes();
        exact_line.resize(MAX_CHUNK_LINE_LEN, b'x');
        let mut resp_ok = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
        resp_ok.extend_from_slice(&exact_line);
        resp_ok.extend_from_slice(b"\r\n");
        resp_ok.extend_from_slice(body);
        resp_ok.extend_from_slice(b"\r\n0\r\n\r\n");
        let mut s_ok = MockStream::from_chunks(&[&resp_ok]);
        assert_eq!(
            read_http_get_body(&mut s_ok, deadline).expect("128B chunk line ok"),
            body
        );

        // 2. MAX_CHUNK_LINE_LEN + 1 (129 bytes before \r\n) delivered in ONE chunk -> REJECT
        let mut over_line = format!("{:x};", body.len()).into_bytes();
        over_line.resize(MAX_CHUNK_LINE_LEN + 1, b'x');
        let mut resp_over = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
        resp_over.extend_from_slice(&over_line);
        resp_over.extend_from_slice(b"\r\n");
        resp_over.extend_from_slice(body);
        resp_over.extend_from_slice(b"\r\n0\r\n\r\n");
        let mut s_over = MockStream::from_chunks(&[&resp_over]);
        let err = read_http_get_body(&mut s_over, deadline).unwrap_err();
        assert!(err.contains("chunk-size line too long"), "err={err}");

        // 3. Trailer of exact HTTP_HEADER_LIMIT (8192 bytes including \r\n\r\n) in ONE chunk -> PASS
        let mut exact_trailer = b"X-Pad: ".to_vec();
        exact_trailer.resize(HTTP_HEADER_LIMIT - 4, b't');
        exact_trailer.extend_from_slice(b"\r\n\r\n");
        assert_eq!(exact_trailer.len(), HTTP_HEADER_LIMIT);
        let mut tr_ok = format!(
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n",
            body.len()
        )
        .into_bytes();
        tr_ok.extend_from_slice(body);
        tr_ok.extend_from_slice(b"\r\n0\r\n");
        tr_ok.extend_from_slice(&exact_trailer);
        let mut s_tr_ok = MockStream::from_chunks(&[&tr_ok]);
        assert_eq!(
            read_http_get_body(&mut s_tr_ok, deadline).expect("exact trailer ok"),
            body
        );

        // 4. Trailer of HTTP_HEADER_LIMIT + 1 (8193 bytes including \r\n\r\n) in ONE chunk -> REJECT
        let mut over_trailer = b"X-Pad: ".to_vec();
        over_trailer.resize(HTTP_HEADER_LIMIT - 3, b't');
        over_trailer.extend_from_slice(b"\r\n\r\n");
        assert_eq!(over_trailer.len(), HTTP_HEADER_LIMIT + 1);
        let mut tr_over = format!(
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n",
            body.len()
        )
        .into_bytes();
        tr_over.extend_from_slice(body);
        tr_over.extend_from_slice(b"\r\n0\r\n");
        tr_over.extend_from_slice(&over_trailer);
        let mut s_tr_over = MockStream::from_chunks(&[&tr_over]);
        let err = read_http_get_body(&mut s_tr_over, deadline).unwrap_err();
        assert!(err.contains("trailer exceeds limit"), "err={err}");
    }

    #[test]
    fn exit_ip_http_framing_cl_chunked_eof_redirects_truncation_errors_and_ip_validation() {
        let deadline = Instant::now() + Duration::from_secs(5);
        let parsed = parse_exit_ip_url("http://ip.example.com/geo?key=secret-token").unwrap();

        // 1. Coalesced HTTP CONNECT + Content-Length JSON response succeeds via PrefixedStream
        let s_cl = MockStream::from_chunks(&[
            b"HTTP/1.1 200 OK\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 43\r\n\r\n{\"ip\":\"203.0.113.5\",",
            b"\"country_code\":\"US\"}   ",
        ]);
        match fetch_exit_ip_over_stream(s_cl, &http_proxy_with_auth(), &parsed, deadline) {
            ExitIpOutcome::Found(ip, region) => {
                assert_eq!(ip, "203.0.113.5");
                assert_eq!(region.as_deref(), Some("US"));
            }
            other => panic!("expected Found, got {other:?}"),
        }

        // 2. Chunked response with IPv6 succeeds
        let mut s_ch = MockStream::from_chunks(&[
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n10\r\n{\"ip\":\"2001:db8:",
            b"\r\n13\r\n:1\",\"country\":\"JP\"}\r\n0\r\n\r\n",
        ]);
        let body_ch = read_http_get_body(&mut s_ch, deadline).expect("chunked ok");
        assert_eq!(
            parse_exit_ip_json_body(&body_ch),
            ExitIpOutcome::Found("2001:db8::1".into(), Some("JP".into()))
        );

        // 3. EOF-delimited response succeeds on clean EOF, fails on read error
        let mut s_eof =
            MockStream::from_chunks(&[b"HTTP/1.1 200 OK\r\n\r\n{\"ip\":\"198.51.100.7\"}"]);
        let body_eof = read_http_get_body(&mut s_eof, deadline).expect("eof ok");
        assert_eq!(
            parse_exit_ip_json_body(&body_eof),
            ExitIpOutcome::Found("198.51.100.7".into(), None)
        );
        let mut s_ioerr = MockStream::with_error(
            &[b"HTTP/1.1 200 OK\r\n\r\n{\"ip\":\"198.51.100.7\"}"],
            io::ErrorKind::ConnectionReset,
        );
        assert!(read_http_get_body(&mut s_ioerr, deadline).is_err());

        // 4. Truncated Content-Length & truncated chunked body rejected
        let mut s_cl_trunc = MockStream::from_chunks(&[
            b"HTTP/1.1 200 OK\r\nContent-Length: 50\r\n\r\n{\"ip\":\"1.2.3.4\"}",
        ]);
        assert!(read_http_get_body(&mut s_cl_trunc, deadline).is_err());

        let mut s_ch_trunc = MockStream::from_chunks(&[
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n10\r\n{\"ip\":\"1.2.3.4\"}",
        ]);
        assert!(read_http_get_body(&mut s_ch_trunc, deadline).is_err());

        // 5. Redirect 3xx and non-200 status rejected (never followed)
        for code in [
            "301 Moved Permanently",
            "302 Found",
            "307 Temporary Redirect",
            "502 Bad Gateway",
        ] {
            let raw = format!("HTTP/1.1 {code}\r\nLocation: http://evil.test/\r\n\r\n");
            let mut sr = MockStream::from_chunks(&[raw.as_bytes()]);
            let err = read_http_get_body(&mut sr, deadline).unwrap_err();
            assert!(!err.contains("evil.test"));
        }

        // 6. Invalid IP string in JSON rejected
        for bad_json in [
            b"{\"ip\":\"not-an-ip\"}" as &[u8],
            b"{\"ip\":\"999.0.0.1\"}",
            b"{\"ip\":\"1.2.3.4\\n\"}",
            b"{\"ip\":\"\"}",
        ] {
            assert!(matches!(
                parse_exit_ip_json_body(bad_json),
                ExitIpOutcome::Failed(_)
            ));
        }

        // 7. Oversized Content-Length rejected
        let raw_big = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
            EXIT_IP_BODY_LIMIT + 1
        );
        let mut s_cl_big = MockStream::from_chunks(&[raw_big.as_bytes()]);
        assert!(read_http_get_body(&mut s_cl_big, deadline).is_err());
    }

    enum FakeHttpProxyBehavior {
        Tunnel,
        Reject(u16),
        Stall(Duration),
    }

    fn local_http_node(id: &str, port: u16) -> ProxyConfig {
        ProxyConfig {
            id: id.into(),
            name: id.into(),
            proxy_type: "http".into(),
            host: "127.0.0.1".into(),
            port,
            username: "chain-user".into(),
            password: "chain-secret".into(),
            send_domain: true,
            chain: None,
            health: None,
        }
    }

    fn read_test_http_headers(stream: &mut TcpStream) -> String {
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut bytes = Vec::new();
        while !bytes.ends_with(b"\r\n\r\n") {
            let mut byte = [0u8; 1];
            stream.read_exact(&mut byte).unwrap();
            bytes.push(byte[0]);
            assert!(bytes.len() <= HTTP_HEADER_LIMIT);
        }
        String::from_utf8(bytes).unwrap()
    }

    fn spawn_fake_http_proxy(
        id: &str,
        behavior: FakeHttpProxyBehavior,
    ) -> (
        ProxyConfig,
        Arc<std::sync::Mutex<Vec<String>>>,
        std::thread::JoinHandle<()>,
    ) {
        use std::sync::Mutex;

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let requests = Arc::new(Mutex::new(Vec::new()));
        let recorded = Arc::clone(&requests);
        let handle = std::thread::spawn(move || {
            let (mut client, _) = listener.accept().unwrap();
            let request = read_test_http_headers(&mut client);
            let first_line = request.lines().next().unwrap().to_owned();
            let target = first_line
                .strip_prefix("CONNECT ")
                .and_then(|rest| rest.strip_suffix(" HTTP/1.1"))
                .unwrap()
                .to_owned();
            recorded.lock().unwrap().push(target.clone());
            match behavior {
                FakeHttpProxyBehavior::Reject(status) => {
                    write!(client, "HTTP/1.1 {status} Rejected\r\n\r\n").unwrap();
                }
                FakeHttpProxyBehavior::Stall(delay) => std::thread::sleep(delay),
                FakeHttpProxyBehavior::Tunnel => {
                    let mut upstream = TcpStream::connect(target).unwrap();
                    client
                        .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                        .unwrap();
                    let mut client_reader = client.try_clone().unwrap();
                    let mut upstream_writer = upstream.try_clone().unwrap();
                    let forward = std::thread::spawn(move || {
                        let _ = io::copy(&mut client_reader, &mut upstream_writer);
                    });
                    let _ = io::copy(&mut upstream, &mut client);
                    forward.join().unwrap();
                }
            }
        });
        (local_http_node(id, port), requests, handle)
    }

    fn spawn_fake_target() -> (u16, std::thread::JoinHandle<()>) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let request = read_test_http_headers(&mut stream);
            assert!(request.starts_with("GET / HTTP/1.0\r\n"));
            stream
                .write_all(b"HTTP/1.0 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .unwrap();
        });
        (port, handle)
    }

    #[test]
    fn real_two_http_hops_establish_an_end_to_end_connect_tunnel() {
        let (target_port, target) = spawn_fake_target();
        let (hop2, hop2_requests, hop2_server) =
            spawn_fake_http_proxy("hop2", FakeHttpProxyBehavior::Tunnel);
        let (hop1, hop1_requests, hop1_server) =
            spawn_fake_http_proxy("hop1", FakeHttpProxyBehavior::Tunnel);

        let result = test_proxy_chain(
            &[hop1.clone(), hop2.clone()],
            "127.0.0.1",
            target_port,
            false,
            "",
        );

        assert_ne!(result.status, "error", "{:?}", result.steps);
        assert!(result.latency_ms.is_some());
        assert!(!result.udp_supported);
        assert!(result.steps.iter().any(|step| {
            step.key == "step2" && step.detail.contains("target replied: HTTP/1.0 200 OK")
        }));
        assert_eq!(
            hop1_requests.lock().unwrap().as_slice(),
            &[format!("127.0.0.1:{}", hop2.port)]
        );
        assert_eq!(
            hop2_requests.lock().unwrap().as_slice(),
            &[format!("127.0.0.1:{target_port}")]
        );
        let debug = format!("{result:?}");
        assert!(!debug.contains("chain-user"));
        assert!(!debug.contains("chain-secret"));
        hop1_server.join().unwrap();
        hop2_server.join().unwrap();
        target.join().unwrap();
    }

    #[test]
    fn real_chain_reports_the_failing_second_hop_without_leaking_credentials() {
        let (hop2, _, hop2_server) =
            spawn_fake_http_proxy("bad-hop2", FakeHttpProxyBehavior::Reject(403));
        let (hop1, _, hop1_server) = spawn_fake_http_proxy("hop1", FakeHttpProxyBehavior::Tunnel);

        let result = test_proxy_chain(&[hop1, hop2], "example.test", 80, false, "");

        assert_eq!(result.status, "error");
        assert_eq!(result.latency_ms, None);
        let detail = &result.steps[0].detail;
        assert!(detail.contains("hop 2 (bad-hop2)"), "{detail}");
        assert!(detail.contains("403"), "{detail}");
        assert!(!detail.contains("chain-user"));
        assert!(!detail.contains("chain-secret"));
        hop1_server.join().unwrap();
        hop2_server.join().unwrap();
    }

    #[test]
    fn real_chain_times_out_a_stalled_second_hop() {
        let (hop2, _, hop2_server) = spawn_fake_http_proxy(
            "slow-hop2",
            FakeHttpProxyBehavior::Stall(Duration::from_millis(150)),
        );
        let (hop1, _, hop1_server) = spawn_fake_http_proxy("hop1", FakeHttpProxyBehavior::Tunnel);

        let started = Instant::now();
        let result = test_proxy_chain_with_connect_timeout(
            &[hop1, hop2],
            "example.test",
            80,
            false,
            "",
            Duration::from_millis(25),
        );

        assert_eq!(result.status, "error");
        assert!(started.elapsed() < Duration::from_secs(2));
        let detail = &result.steps[0].detail;
        assert!(detail.contains("hop 2 (slow-hop2)"), "{detail}");
        assert!(detail.contains("timed out"), "{detail}");
        hop1_server.join().unwrap();
        hop2_server.join().unwrap();
    }
}
