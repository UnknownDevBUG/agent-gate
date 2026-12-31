//! Ephemeral loopback domain-filtered HTTP `CONNECT` + plain-HTTP egress proxy
//! used by `agent-gate sandbox --allow-host <DOMAIN>`.
//!
//! Enforces domain allowlists without root-CA MITM, blocks SSRF/DNS-rebinding to
//! loopback/private/link-local IPs unless explicitly allowlisted, audits every
//! egress decision (metadata only), and tears down its loopback port on `Drop`.

#![cfg_attr(not(target_os = "macos"), allow(dead_code))]

#[cfg(test)]
use std::io::Read;
use std::io::{self, BufRead, BufReader, Write};
use std::net::{IpAddr, Shutdown, SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use anyhow::{bail, Context, Result};

use crate::audit;
use crate::config::AuditConfig;
use crate::proxy::{extract_url_host, host_is_allowed};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const IO_TIMEOUT: Duration = Duration::from_secs(120);
const MAX_HEADER_LINES: usize = 128;

/// Ephemeral loopback egress proxy started for a single `agent-gate sandbox --allow-host` run.
pub struct EphemeralEgressProxy {
    addr: SocketAddr,
    shutdown: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl EphemeralEgressProxy {
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// Standard HTTP/HTTPS proxy environment variables pointing the sandboxed child at this bridge.
    pub fn env_vars(&self) -> Vec<(&'static str, String)> {
        let url = format!("http://{}", self.addr);
        vec![
            ("HTTP_PROXY", url.clone()),
            ("HTTPS_PROXY", url.clone()),
            ("ALL_PROXY", url.clone()),
            ("http_proxy", url.clone()),
            ("https_proxy", url.clone()),
            ("all_proxy", url),
            ("NO_PROXY", String::new()),
            ("no_proxy", String::new()),
        ]
    }

    pub fn stop(mut self) {
        self.shutdown_inner();
    }

    fn shutdown_inner(&mut self) {
        self.shutdown.store(true, Ordering::Release);
        let _ = TcpStream::connect_timeout(&self.addr, Duration::from_millis(200));
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for EphemeralEgressProxy {
    fn drop(&mut self) {
        self.shutdown_inner();
    }
}

/// Normalize user-supplied `--allow-host` entries (`https://api.openai.com/` -> `api.openai.com`).
pub fn normalize_allow_hosts(raw: &[String]) -> Result<Vec<String>> {
    let mut out = Vec::with_capacity(raw.len());
    for entry in raw {
        let trimmed = entry.trim();
        if trimmed.is_empty() {
            continue;
        }
        let host = if trimmed.contains("://") {
            extract_url_host(trimmed).unwrap_or_default()
        } else {
            trimmed
                .trim_end_matches('/')
                .split(':')
                .next()
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase()
        };
        if host.is_empty() || host == "*" || host == "*." {
            bail!("invalid --allow-host pattern '{entry}' (wildcard-all is rejected fail-closed)");
        }
        if !out.contains(&host) {
            out.push(host);
        }
    }
    if out.is_empty() {
        bail!("--allow-host requires at least one valid domain or host pattern");
    }
    Ok(out)
}

/// Start an ephemeral loopback egress proxy on `127.0.0.1:0`.
pub fn start_ephemeral(
    allow_hosts: Vec<String>,
    audit_path: PathBuf,
    agent: String,
) -> Result<EphemeralEgressProxy> {
    let normalized = normalize_allow_hosts(&allow_hosts)?;
    let listener =
        TcpListener::bind("127.0.0.1:0").context("cannot bind ephemeral sandbox egress proxy")?;
    let actual_addr = listener.local_addr()?;
    listener
        .set_nonblocking(true)
        .context("cannot configure non-blocking sandbox egress listener")?;

    let shutdown = Arc::new(AtomicBool::new(false));
    let shutdown_loop = Arc::clone(&shutdown);
    let shared_hosts = Arc::new(normalized);
    let shared_audit = Arc::new(audit_path);
    let shared_agent = Arc::new(agent);

    let handle = thread::spawn(move || {
        while !shutdown_loop.load(Ordering::Acquire) {
            match listener.accept() {
                Ok((stream, _)) => {
                    if shutdown_loop.load(Ordering::Acquire) {
                        break;
                    }
                    let _ = stream.set_nonblocking(false);
                    let hosts = Arc::clone(&shared_hosts);
                    let audit_p = Arc::clone(&shared_audit);
                    let ag = Arc::clone(&shared_agent);
                    thread::spawn(move || {
                        let ctx = EgressContext {
                            allow_hosts: &hosts,
                            audit_path: &audit_p,
                            agent: &ag,
                        };
                        let _ = handle_connection(stream, &ctx);
                    });
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(15));
                }
                Err(_) => break,
            }
        }
    });

    Ok(EphemeralEgressProxy {
        addr: actual_addr,
        shutdown,
        handle: Some(handle),
    })
}

struct EgressContext<'a> {
    allow_hosts: &'a [String],
    audit_path: &'a Path,
    agent: &'a str,
}

fn handle_connection(mut client: TcpStream, ctx: &EgressContext<'_>) -> Result<()> {
    client.set_read_timeout(Some(IO_TIMEOUT)).ok();
    client.set_write_timeout(Some(IO_TIMEOUT)).ok();

    let mut reader = BufReader::new(client.try_clone()?);
    let mut request_line = String::new();
    if reader.read_line(&mut request_line)? == 0 {
        return Ok(());
    }
    let parts: Vec<&str> = request_line.split_whitespace().collect();
    if parts.len() < 3 {
        return write_http_error(&mut client, 400, "Bad Request", "malformed proxy request");
    }
    let (method, target, version) = (parts[0], parts[1], parts[2]);

    let mut headers = Vec::new();
    for _ in 0..MAX_HEADER_LINES {
        let mut line = String::new();
        let n = reader.read_line(&mut line)?;
        if n == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        headers.push(line);
    }

    if method.eq_ignore_ascii_case("CONNECT") {
        handle_connect(&mut client, target, ctx)
    } else {
        handle_plain_http(
            &mut client,
            &mut reader,
            (method, target, version),
            &headers,
            ctx,
        )
    }
}

fn handle_connect(client: &mut TcpStream, authority: &str, ctx: &EgressContext<'_>) -> Result<()> {
    let Some((host, port)) = parse_host_port(authority, 443) else {
        return write_http_error(client, 400, "Bad Request", "invalid CONNECT target");
    };
    let resolved = match validate_and_resolve(&host, port, ctx.allow_hosts) {
        Ok(addr) => addr,
        Err(reason) => {
            record_egress_audit(ctx, "block", &host, port, &reason);
            return write_http_error(client, 403, "Forbidden", &reason);
        }
    };

    let upstream = match TcpStream::connect_timeout(&resolved, CONNECT_TIMEOUT) {
        Ok(s) => s,
        Err(err) => {
            let msg = format!("upstream connect failed for {host}:{port}: {err}");
            return write_http_error(client, 502, "Bad Gateway", &msg);
        }
    };
    upstream.set_read_timeout(Some(IO_TIMEOUT)).ok();
    upstream.set_write_timeout(Some(IO_TIMEOUT)).ok();

    record_egress_audit(
        ctx,
        "allow",
        &host,
        port,
        "domain matched sandbox allowlist",
    );
    client.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")?;
    client.flush()?;

    tunnel_bidirectional(client, upstream)
}

fn handle_plain_http<R: BufRead>(
    client: &mut TcpStream,
    reader: &mut R,
    req_line: (&str, &str, &str),
    raw_headers: &[String],
    ctx: &EgressContext<'_>,
) -> Result<()> {
    let (method, target_uri, version) = req_line;
    let Some((host, port, origin_path)) = parse_http_proxy_uri(target_uri) else {
        let reason = format!("unsupported or non-http proxy target '{target_uri}'");
        record_egress_audit(ctx, "block", target_uri, 0, &reason);
        return write_http_error(client, 403, "Forbidden", &reason);
    };
    let resolved = match validate_and_resolve(&host, port, ctx.allow_hosts) {
        Ok(addr) => addr,
        Err(reason) => {
            record_egress_audit(ctx, "block", &host, port, &reason);
            return write_http_error(client, 403, "Forbidden", &reason);
        }
    };

    let content_length: usize = raw_headers
        .iter()
        .find_map(|line| {
            let (k, v) = line.split_once(':')?;
            k.trim()
                .eq_ignore_ascii_case("content-length")
                .then(|| v.trim().parse().ok())
                .flatten()
        })
        .unwrap_or(0);
    let mut body = vec![0u8; content_length.min(16 * 1024 * 1024)];
    if !body.is_empty() {
        reader.read_exact(&mut body)?;
    }

    let mut upstream = match TcpStream::connect_timeout(&resolved, CONNECT_TIMEOUT) {
        Ok(s) => s,
        Err(err) => {
            let msg = format!("upstream connect failed for {host}:{port}: {err}");
            return write_http_error(client, 502, "Bad Gateway", &msg);
        }
    };
    upstream.set_read_timeout(Some(IO_TIMEOUT)).ok();
    upstream.set_write_timeout(Some(IO_TIMEOUT)).ok();
    record_egress_audit(
        ctx,
        "allow",
        &host,
        port,
        "domain matched sandbox allowlist",
    );

    write!(upstream, "{method} {origin_path} {version}\r\n")?;
    let mut saw_host = false;
    for line in raw_headers {
        if let Some((k, _)) = line.split_once(':') {
            let key = k.trim();
            if key.eq_ignore_ascii_case("proxy-connection")
                || key.eq_ignore_ascii_case("proxy-authorization")
                || key.eq_ignore_ascii_case("connection")
            {
                continue;
            }
            saw_host |= key.eq_ignore_ascii_case("host");
        }
        upstream.write_all(line.as_bytes())?;
    }
    if !saw_host {
        if port == 80 {
            write!(upstream, "Host: {host}\r\n")?;
        } else {
            write!(upstream, "Host: {host}:{port}\r\n")?;
        }
    }
    upstream.write_all(b"Connection: close\r\n\r\n")?;
    if !body.is_empty() {
        upstream.write_all(&body)?;
    }
    upstream.flush()?;

    let _ = io::copy(&mut upstream, client);
    let _ = client.flush();
    Ok(())
}

fn tunnel_bidirectional(client: &mut TcpStream, upstream: TcpStream) -> Result<()> {
    let mut client_r = client.try_clone()?;
    let mut upstream_w = upstream.try_clone()?;
    let mut upstream_r = upstream;
    let mut client_w = client.try_clone()?;

    let c2u = thread::spawn(move || {
        let _ = io::copy(&mut client_r, &mut upstream_w);
        let _ = upstream_w.shutdown(Shutdown::Write);
    });
    let _ = io::copy(&mut upstream_r, &mut client_w);
    let _ = client_w.shutdown(Shutdown::Write);
    let _ = c2u.join();
    Ok(())
}

/// Validate `host` against `allow_hosts`, reject unlisted IP literals and SSRF/DNS-rebinding
/// targets (private/loopback/link-local IPs unless explicitly allowlisted), and resolve an addr.
pub fn validate_and_resolve(
    host: &str,
    port: u16,
    allow_hosts: &[String],
) -> std::result::Result<SocketAddr, String> {
    let clean_host = host.trim().to_ascii_lowercase();
    if clean_host.is_empty() || port == 0 {
        return Err("empty host or invalid port".to_string());
    }

    let is_ip_literal = clean_host.parse::<IpAddr>().is_ok();
    let explicitly_listed = allow_hosts
        .iter()
        .any(|p| p.trim().eq_ignore_ascii_case(&clean_host));

    if is_ip_literal {
        if !explicitly_listed {
            return Err(format!(
                "direct IP egress '{clean_host}:{port}' blocked (not explicitly allowlisted)"
            ));
        }
    } else if !host_is_allowed(&clean_host, allow_hosts) {
        return Err(format!(
            "egress host '{clean_host}:{port}' blocked (not in sandbox --allow-host)"
        ));
    }

    let addrs: Vec<SocketAddr> = (clean_host.as_str(), port)
        .to_socket_addrs()
        .map_err(|e| format!("DNS resolution failed for '{clean_host}:{port}': {e}"))?
        .collect();
    if addrs.is_empty() {
        return Err(format!("no addresses resolved for '{clean_host}:{port}'"));
    }

    // Prevent DNS rebinding to loopback / RFC1918 / link-local metadata IPs unless the exact
    // IP literal or `localhost` was explicitly allowlisted by the user.
    let allow_non_public = explicitly_listed && (is_ip_literal || clean_host == "localhost");
    for addr in addrs {
        if allow_non_public || !is_non_public_ip(addr.ip()) {
            return Ok(addr);
        }
    }
    Err(format!(
        "egress host '{clean_host}:{port}' resolved only to private/loopback/link-local IP (SSRF blocked)"
    ))
}

fn is_non_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_multicast()
                // Carrier-grade NAT 100.64.0.0/10
                || (v4.octets()[0] == 100 && (v4.octets()[1] & 0b1100_0000) == 64)
        }
        IpAddr::V6(v6) => {
            let seg0 = v6.segments()[0];
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (seg0 & 0xfe00) == 0xfc00 // unique local fc00::/7
                || (seg0 & 0xffc0) == 0xfe80 // link-local fe80::/10
        }
    }
}

fn parse_host_port(authority: &str, default_port: u16) -> Option<(String, u16)> {
    let trimmed = authority.trim();
    if trimmed.is_empty() || trimmed.contains('/') || trimmed.contains('@') {
        return None;
    }
    if let Some(rest) = trimmed.strip_prefix('[') {
        let (host, after) = rest.split_once(']')?;
        let port = if let Some(p) = after.strip_prefix(':') {
            p.parse().ok()?
        } else if after.is_empty() {
            default_port
        } else {
            return None;
        };
        return Some((host.to_ascii_lowercase(), port));
    }
    if let Some((host, p)) = trimmed.rsplit_once(':') {
        let port = p.parse().ok()?;
        if host.is_empty() {
            return None;
        }
        Some((host.to_ascii_lowercase(), port))
    } else {
        Some((trimmed.to_ascii_lowercase(), default_port))
    }
}

fn parse_http_proxy_uri(uri: &str) -> Option<(String, u16, String)> {
    let rest = uri.strip_prefix("http://")?;
    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    let (host, port) = parse_host_port(authority, 80)?;
    Some((host, port, path.to_string()))
}

fn write_http_error(stream: &mut TcpStream, status: u16, text: &str, reason: &str) -> Result<()> {
    let body = format!("agent-gate sandbox egress: {reason}\n");
    write!(
        stream,
        "HTTP/1.1 {status} {text}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )?;
    stream.flush()?;
    Ok(())
}

fn record_egress_audit(ctx: &EgressContext<'_>, action: &str, host: &str, port: u16, reason: &str) {
    let audit_cfg = AuditConfig {
        path: ctx.audit_path.to_path_buf(),
        ..Default::default()
    };
    let target = if port > 0 {
        format!("{host}:{port}")
    } else {
        host.to_string()
    };
    let _ = audit::append(
        &audit_cfg,
        &audit::Record {
            ts: audit::now_unix(),
            action: action.to_string(),
            mode: "enforce".to_string(),
            request_id: Some(crate::security::generate_request_id()),
            source: Some("egress".to_string()),
            agent: Some(ctx.agent.to_string()),
            tool: Some("sandbox_egress".to_string()),
            latency_ms: Some(0),
            rule: Some("sandbox-egress".to_string()),
            reason: Some(reason.to_string()),
            command: Some(target),
        },
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_allow_hosts_strips_schemes_and_rejects_wildcard_all() {
        let ok = normalize_allow_hosts(&[
            "https://API.Anthropic.com/".to_string(),
            "*.github.com".to_string(),
            "api.anthropic.com".to_string(),
        ])
        .unwrap();
        assert_eq!(ok, vec!["api.anthropic.com", "*.github.com"]);
        assert!(normalize_allow_hosts(&["*".to_string()]).is_err());
        assert!(normalize_allow_hosts(&["*.".to_string()]).is_err());
        assert!(normalize_allow_hosts(&[]).is_err());
    }

    #[test]
    fn validate_blocks_unlisted_domains_and_ssrf_ips() {
        let allowed = vec!["api.anthropic.com".to_string(), "*.github.com".to_string()];
        let err = validate_and_resolve("evil.example", 443, &allowed).unwrap_err();
        assert!(err.contains("not in sandbox --allow-host"), "err: {err}");

        let ip_err = validate_and_resolve("169.254.169.254", 80, &allowed).unwrap_err();
        assert!(ip_err.contains("direct IP egress"), "err: {ip_err}");

        let lo_err = validate_and_resolve("127.0.0.1", 8080, &allowed).unwrap_err();
        assert!(lo_err.contains("direct IP egress"), "err: {lo_err}");

        // Explicit loopback IP in allowlist is permitted for local integration tests.
        let explicit = vec!["127.0.0.1".to_string()];
        let resolved = validate_and_resolve("127.0.0.1", 4318, &explicit).unwrap();
        assert_eq!(resolved, "127.0.0.1:4318".parse::<SocketAddr>().unwrap());
    }

    #[test]
    fn non_public_ip_classifier_catches_metadata_rfc1918_and_loopback() {
        assert!(is_non_public_ip("127.0.0.1".parse().unwrap()));
        assert!(is_non_public_ip("10.0.0.5".parse().unwrap()));
        assert!(is_non_public_ip("172.16.1.2".parse().unwrap()));
        assert!(is_non_public_ip("192.168.1.1".parse().unwrap()));
        assert!(is_non_public_ip("169.254.169.254".parse().unwrap()));
        assert!(is_non_public_ip("100.64.0.1".parse().unwrap()));
        assert!(is_non_public_ip("::1".parse().unwrap()));
        assert!(is_non_public_ip("fe80::1".parse().unwrap()));
        assert!(is_non_public_ip("fc00::1".parse().unwrap()));
        assert!(!is_non_public_ip("1.1.1.1".parse().unwrap()));
        assert!(!is_non_public_ip("8.8.8.8".parse().unwrap()));
    }

    #[test]
    fn ephemeral_egress_proxy_tunnels_allowed_connect_and_blocks_denied_host() {
        let target_listener = match TcpListener::bind("127.0.0.1:0") {
            Ok(l) => l,
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied => return,
            Err(e) => panic!("bind target: {e}"),
        };
        let target_addr = target_listener.local_addr().unwrap();
        let target_thread = thread::spawn(move || {
            let (mut s, _) = target_listener.accept().unwrap();
            let mut buf = [0u8; 4];
            s.read_exact(&mut buf).unwrap();
            assert_eq!(&buf, b"PING");
            s.write_all(b"PONG").unwrap();
            s.flush().unwrap();
        });

        let dir = std::env::temp_dir().join(format!(
            "agent-gate-egress-{}-{}",
            audit::now_unix(),
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let audit_path = dir.join("audit.jsonl");

        let ep = start_ephemeral(
            vec!["127.0.0.1".to_string()],
            audit_path.clone(),
            "test-agent".to_string(),
        )
        .unwrap();
        let proxy_addr = ep.addr();

        // 1. Disallowed host gets HTTP 403 Forbidden.
        let mut denied = match TcpStream::connect(proxy_addr) {
            Ok(s) => s,
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
                ep.stop();
                let _ = std::fs::remove_dir_all(&dir);
                return;
            }
            Err(e) => panic!("connect egress proxy: {e}"),
        };
        write!(
            denied,
            "CONNECT evil.example:443 HTTP/1.1\r\nHost: evil.example:443\r\n\r\n"
        )
        .unwrap();
        denied.flush().unwrap();
        let mut denied_resp = String::new();
        denied.read_to_string(&mut denied_resp).unwrap();
        assert!(denied_resp.contains("403 Forbidden"), "resp: {denied_resp}");

        // 2. Allowed host tunnels bidirectionally via HTTP CONNECT.
        let mut ok_client = TcpStream::connect(proxy_addr).unwrap();
        write!(
            ok_client,
            "CONNECT {target_addr} HTTP/1.1\r\nHost: {target_addr}\r\n\r\n"
        )
        .unwrap();
        ok_client.flush().unwrap();
        let mut reader = BufReader::new(ok_client.try_clone().unwrap());
        let mut status_line = String::new();
        reader.read_line(&mut status_line).unwrap();
        assert!(
            status_line.contains("200 Connection Established"),
            "status: {status_line}"
        );
        let mut blank = String::new();
        reader.read_line(&mut blank).unwrap();

        ok_client.write_all(b"PING").unwrap();
        ok_client.flush().unwrap();
        let mut reply = [0u8; 4];
        reader.read_exact(&mut reply).unwrap();
        assert_eq!(&reply, b"PONG");
        drop(reader);
        drop(ok_client);

        target_thread.join().unwrap();
        ep.stop();

        let log = std::fs::read_to_string(&audit_path).unwrap();
        assert!(log.contains("\"rule\":\"sandbox-egress\""));
        assert!(log.contains("\"action\":\"block\""));
        assert!(log.contains("\"action\":\"allow\""));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
