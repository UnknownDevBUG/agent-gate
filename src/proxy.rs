//! Opt-in local HTTP/1.1 reverse proxy (`agent-gate proxy`) for capturing outbound AI API
//! calls and token usage across CLI agents and Desktop Apps without root-CA MITM.
//!
//! Binds strictly to `127.0.0.1`. Forwards requests via `ureq` (rustls), strips all
//! authentication headers before logging, and records metadata + token counts only.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use serde_json::Value;

use crate::config::{Config, TrafficConfig};
use crate::traffic::TrafficRecord;
use crate::{audit, protocol, traffic};

const MAX_REQUEST_BYTES: usize = 32 * 1024 * 1024;

struct RelayedResponse {
    status: u16,
    body_bytes: usize,
    model: Option<String>,
    input_tokens: u64,
    output_tokens: u64,
    cache_tokens: u64,
}

#[derive(Debug, Clone)]
pub struct ProxyOptions {
    pub host: String,
    pub port: u16,
    /// Optional default upstream base URL (e.g. `https://api.deepseek.com` or `http://127.0.0.1:1234`).
    pub upstream: Option<String>,
    /// Optional label recorded as `agent` when caller doesn't send `x-agent-gate-agent`.
    pub agent: Option<String>,
}

/// Ephemeral loopback reverse proxy started for a single `agent-gate run --proxy` invocation.
/// Stops accepting and releases the loopback port automatically on `Drop`.
pub struct EphemeralProxy {
    addr: SocketAddr,
    has_custom_upstream: bool,
    shutdown: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl EphemeralProxy {
    #[cfg(test)]
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// Provider base URL environment variables pointing child agents at this ephemeral proxy.
    pub fn env_vars(&self) -> Vec<(&'static str, String)> {
        let base = format!("http://{}", self.addr);
        if self.has_custom_upstream {
            vec![
                ("AGENT_GATE_PROXY_URL", base.clone()),
                ("ANTHROPIC_BASE_URL", base.clone()),
                ("OPENAI_BASE_URL", base.clone()),
                ("DEEPSEEK_BASE_URL", base.clone()),
                ("GEMINI_BASE_URL", base.clone()),
                ("GEMINI_API_BASE", base.clone()),
                ("OLLAMA_HOST", base),
            ]
        } else {
            vec![
                ("AGENT_GATE_PROXY_URL", base.clone()),
                ("ANTHROPIC_BASE_URL", format!("{base}/anthropic")),
                ("OPENAI_BASE_URL", format!("{base}/openai/v1")),
                ("DEEPSEEK_BASE_URL", format!("{base}/deepseek/v1")),
                ("GEMINI_BASE_URL", format!("{base}/gemini")),
                ("GEMINI_API_BASE", format!("{base}/gemini")),
                ("OLLAMA_HOST", format!("{base}/ollama")),
            ]
        }
    }

    /// Explicitly stop the background listener thread and release the loopback socket.
    pub fn stop(mut self) {
        self.shutdown_inner();
    }

    fn shutdown_inner(&mut self) {
        self.shutdown.store(true, Ordering::Release);
        // Wake the blocking `accept()` loop cleanly on loopback.
        let _ = TcpStream::connect_timeout(&self.addr, Duration::from_millis(200));
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for EphemeralProxy {
    fn drop(&mut self) {
        self.shutdown_inner();
    }
}

/// Bind an ephemeral loopback proxy (`127.0.0.1:0` when `opts.port == 0`) on a background thread.
pub fn start_ephemeral(
    traffic_cfg: TrafficConfig,
    audit_path: PathBuf,
    opts: ProxyOptions,
) -> Result<EphemeralProxy> {
    if opts.host != "127.0.0.1" && opts.host != "localhost" && opts.host != "::1" {
        bail!(
            "refusing to bind proxy to non-loopback address '{}'",
            opts.host
        );
    }
    let addr = format!("{}:{}", opts.host, opts.port);
    let listener = TcpListener::bind(&addr)
        .with_context(|| format!("cannot bind ephemeral agent-gate proxy on {addr}"))?;
    let actual_addr = listener.local_addr()?;
    listener
        .set_nonblocking(true)
        .context("cannot configure non-blocking ephemeral proxy listener")?;
    let has_custom_upstream = opts.upstream.is_some();
    let shutdown = Arc::new(AtomicBool::new(false));
    let shutdown_loop = Arc::clone(&shutdown);
    let shared_cfg = Arc::new(traffic_cfg);
    let shared_audit = Arc::new(audit_path);
    let shared_opts = Arc::new(opts);

    let handle = thread::spawn(move || {
        while !shutdown_loop.load(Ordering::Acquire) {
            match listener.accept() {
                Ok((stream, _)) => {
                    if shutdown_loop.load(Ordering::Acquire) {
                        break;
                    }
                    let _ = stream.set_nonblocking(false);
                    let cfg = Arc::clone(&shared_cfg);
                    let audit_p = Arc::clone(&shared_audit);
                    let o = Arc::clone(&shared_opts);
                    thread::spawn(move || {
                        if let Err(err) = handle_connection(stream, &cfg, &audit_p, &o) {
                            eprintln!("agent-gate proxy: {err:#}");
                        }
                    });
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(15));
                }
                Err(_) => break,
            }
        }
    });

    Ok(EphemeralProxy {
        addr: actual_addr,
        has_custom_upstream,
        shutdown,
        handle: Some(handle),
    })
}

/// Start the local opt-in reverse proxy on `127.0.0.1:<port>`.
pub fn run(policy_path: &Path, config: &Config, opts: ProxyOptions) -> Result<()> {
    if opts.host != "127.0.0.1" && opts.host != "localhost" && opts.host != "::1" {
        bail!(
            "refusing to bind proxy to non-loopback address '{}'",
            opts.host
        );
    }
    let addr = format!("{}:{}", opts.host, opts.port);
    let listener = TcpListener::bind(&addr)
        .with_context(|| format!("cannot bind agent-gate proxy on {addr}"))?;
    let actual_addr = listener.local_addr()?;

    println!("agent-gate proxy listening on http://{actual_addr}");
    println!("Point any CLI or Desktop App at it (zero root-CA required):");
    println!("  export ANTHROPIC_BASE_URL=http://{actual_addr}/anthropic");
    println!("  export OPENAI_BASE_URL=http://{actual_addr}/openai/v1");
    println!("  export DEEPSEEK_BASE_URL=http://{actual_addr}/deepseek/v1");
    println!("  export OLLAMA_HOST=http://{actual_addr}/ollama");
    println!("  export GEMINI_API_BASE=http://{actual_addr}/gemini");
    if let Some(up) = opts.upstream.as_deref() {
        println!("  default upstream: {up}");
    }
    println!(
        "Logging metadata + tokens only (zero API keys/bodies) -> {} (policy: {})",
        config.traffic.path.display(),
        policy_path.display()
    );

    serve_listener(
        listener,
        config.traffic.clone(),
        config.audit.path.clone(),
        opts,
    )
}

pub fn serve_listener(
    listener: TcpListener,
    traffic_cfg: TrafficConfig,
    audit_path: std::path::PathBuf,
    opts: ProxyOptions,
) -> Result<()> {
    let shared_cfg = Arc::new(traffic_cfg);
    let shared_audit = Arc::new(audit_path);
    let shared_opts = Arc::new(opts);

    for stream in listener.incoming() {
        let Ok(stream) = stream else {
            continue;
        };
        let cfg = Arc::clone(&shared_cfg);
        let audit_p = Arc::clone(&shared_audit);
        let o = Arc::clone(&shared_opts);
        thread::spawn(move || {
            if let Err(err) = handle_connection(stream, &cfg, &audit_p, &o) {
                eprintln!("agent-gate proxy: {err:#}");
            }
        });
    }
    Ok(())
}

pub fn handle_connection(
    mut client: TcpStream,
    traffic_cfg: &TrafficConfig,
    audit_path: &Path,
    opts: &ProxyOptions,
) -> Result<()> {
    client.set_read_timeout(Some(Duration::from_secs(30))).ok();
    client
        .set_write_timeout(Some(Duration::from_secs(120)))
        .ok();

    let mut reader = BufReader::new(client.try_clone()?);
    let mut request_line = String::new();
    if reader.read_line(&mut request_line)? == 0 {
        return Ok(());
    }
    let parts: Vec<&str> = request_line.split_whitespace().collect();
    if parts.len() < 2 {
        return write_simple(&mut client, 400, "Bad Request", "malformed HTTP request");
    }
    let method = parts[0].to_string();
    let raw_path = parts[1].to_string();

    let mut headers: Vec<(String, String)> = Vec::new();
    let mut content_length: usize = 0;
    let mut is_chunked = false;
    loop {
        let mut line = String::new();
        let n = reader.read_line(&mut line)?;
        if n == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_string();
            let val = v.trim().to_string();
            if key.eq_ignore_ascii_case("content-length") {
                content_length = val.parse().unwrap_or(0);
            } else if key.eq_ignore_ascii_case("transfer-encoding")
                && val.to_ascii_lowercase().contains("chunked")
            {
                is_chunked = true;
            }
            headers.push((key, val));
        }
    }

    let req_body = if is_chunked {
        read_chunked(&mut reader)?
    } else if content_length > 0 {
        if content_length > MAX_REQUEST_BYTES {
            return write_simple(&mut client, 413, "Payload Too Large", "request too large");
        }
        let mut buf = vec![0u8; content_length];
        reader.read_exact(&mut buf)?;
        buf
    } else {
        Vec::new()
    };

    let (provider, upstream_base, forwarded_path) =
        resolve_upstream(&raw_path, opts.upstream.as_deref());
    let target_url = format!("{}{}", upstream_base.trim_end_matches('/'), forwarded_path);

    if let Some(reason) = check_token_budget(traffic_cfg, audit::now_unix()) {
        let body = serde_json::json!({
            "error": {
                "type": "rate_limit_error",
                "message": format!("agent-gate: {reason}")
            }
        })
        .to_string();
        return write_json(&mut client, 429, "Too Many Requests", &body);
    }

    let req_model = extract_model_from_bytes(&req_body);
    let agent_label = detect_proxy_agent(
        &headers,
        opts.agent.as_deref(),
        &provider,
        req_model.as_deref(),
    );

    // Optional upstream host allowlist: block proxy egress to unauthorized domains (HTTP 403).
    if !traffic_cfg.allowed_hosts.is_empty() {
        let host = extract_url_host(&target_url).unwrap_or_default();
        if !host_is_allowed(&host, &traffic_cfg.allowed_hosts) {
            let endpoint = forwarded_path
                .split('?')
                .next()
                .unwrap_or(&forwarded_path)
                .to_string();
            let now = audit::now_unix();
            let reason = format!("upstream host '{host}' not in traffic.allowed_hosts");
            let audit_cfg = crate::config::AuditConfig {
                path: audit_path.to_path_buf(),
                ..Default::default()
            };
            let _ = audit::append(
                &audit_cfg,
                &audit::Record {
                    ts: now,
                    action: "block".to_string(),
                    mode: "enforce".to_string(),
                    request_id: Some(crate::security::generate_request_id()),
                    source: Some("proxy".to_string()),
                    agent: Some(agent_label.clone()),
                    tool: Some("http_request".to_string()),
                    latency_ms: Some(0),
                    rule: Some("proxy-egress".to_string()),
                    reason: Some(reason.clone()),
                    command: Some(format!("{host}{endpoint}")),
                },
            );
            let _ = traffic::append(
                traffic_cfg,
                &TrafficRecord {
                    ts: now,
                    source: "proxy".to_string(),
                    agent: agent_label,
                    provider: provider.clone(),
                    model: req_model.unwrap_or(provider),
                    endpoint,
                    status: 403,
                    input_tokens: 0,
                    output_tokens: 0,
                    cache_tokens: 0,
                    latency_ms: 0,
                    bytes: req_body.len() as u64,
                    background: is_idle_background(audit_path, now, traffic_cfg.idle_mins),
                },
            );
            let body = serde_json::json!({
                "error": {
                    "type": "agent_gate_egress",
                    "message": format!("agent-gate: {reason}")
                }
            })
            .to_string();
            return write_json(&mut client, 403, "Forbidden", &body);
        }
    }

    // Outbound Secret DLP: block requests carrying live API keys or private keys before they leave localhost.
    if traffic_cfg.block_secrets && !req_body.is_empty() {
        // Fail closed on compressed request bodies (gzip/br/deflate) when DLP is enabled so
        // secrets cannot bypass text scanning via Content-Encoding compression.
        if let Some((_, enc)) = headers.iter().find(|(k, v)| {
            k.eq_ignore_ascii_case("content-encoding")
                && !v.trim().is_empty()
                && !v.trim().eq_ignore_ascii_case("identity")
        }) {
            let endpoint = forwarded_path
                .split('?')
                .next()
                .unwrap_or(&forwarded_path)
                .to_string();
            let now = audit::now_unix();
            let reason = format!(
                "compressed request body (Content-Encoding: {}) cannot be inspected by outbound DLP",
                enc.trim()
            );
            let audit_cfg = crate::config::AuditConfig {
                path: audit_path.to_path_buf(),
                ..Default::default()
            };
            let _ = audit::append(
                &audit_cfg,
                &audit::Record {
                    ts: now,
                    action: "block".to_string(),
                    mode: "enforce".to_string(),
                    request_id: Some(crate::security::generate_request_id()),
                    source: Some("proxy".to_string()),
                    agent: Some(agent_label.clone()),
                    tool: Some("http_request".to_string()),
                    latency_ms: Some(0),
                    rule: Some("proxy-dlp".to_string()),
                    reason: Some(reason.clone()),
                    command: Some(endpoint.clone()),
                },
            );
            let _ = traffic::append(
                traffic_cfg,
                &TrafficRecord {
                    ts: now,
                    source: "proxy".to_string(),
                    agent: agent_label,
                    provider: provider.clone(),
                    model: req_model.unwrap_or(provider),
                    endpoint,
                    status: 415,
                    input_tokens: 0,
                    output_tokens: 0,
                    cache_tokens: 0,
                    latency_ms: 0,
                    bytes: req_body.len() as u64,
                    background: is_idle_background(audit_path, now, traffic_cfg.idle_mins),
                },
            );
            let body = serde_json::json!({
                "error": {
                    "type": "agent_gate_dlp",
                    "message": format!("agent-gate: {reason}")
                }
            })
            .to_string();
            return write_json(&mut client, 415, "Unsupported Media Type", &body);
        }

        let body_text = String::from_utf8_lossy(&req_body);
        let secret_rules = crate::scan::find_secret_rules(&body_text);
        if !secret_rules.is_empty() {
            let rule_list = secret_rules.join(", ");
            let endpoint = forwarded_path
                .split('?')
                .next()
                .unwrap_or(&forwarded_path)
                .to_string();
            let now = audit::now_unix();
            let dlp_reason = format!("outbound secret detected ({rule_list})");
            let audit_cfg = crate::config::AuditConfig {
                path: audit_path.to_path_buf(),
                ..Default::default()
            };
            let _ = audit::append(
                &audit_cfg,
                &audit::Record {
                    ts: now,
                    action: "block".to_string(),
                    mode: "enforce".to_string(),
                    request_id: Some(crate::security::generate_request_id()),
                    source: Some("proxy".to_string()),
                    agent: Some(agent_label.clone()),
                    tool: Some("http_request".to_string()),
                    latency_ms: Some(0),
                    rule: Some("proxy-dlp".to_string()),
                    reason: Some(dlp_reason.clone()),
                    command: Some(endpoint.clone()),
                },
            );
            let _ = traffic::append(
                traffic_cfg,
                &TrafficRecord {
                    ts: now,
                    source: "proxy".to_string(),
                    agent: agent_label,
                    provider: provider.clone(),
                    model: req_model.unwrap_or(provider),
                    endpoint,
                    status: 403,
                    input_tokens: 0,
                    output_tokens: 0,
                    cache_tokens: 0,
                    latency_ms: 0,
                    bytes: req_body.len() as u64,
                    background: is_idle_background(audit_path, now, traffic_cfg.idle_mins),
                },
            );
            let body = serde_json::json!({
                "error": {
                    "type": "agent_gate_dlp",
                    "message": format!("agent-gate: outbound request blocked — {dlp_reason}")
                }
            })
            .to_string();
            return write_json(&mut client, 403, "Forbidden", &body);
        }
    }

    let started = Instant::now();
    let http_agent = ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_secs(15))
        .timeout_read(Duration::from_secs(300))
        .build();
    let mut req = http_agent.request(&method, &target_url);
    for (k, v) in &headers {
        let lower = k.to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "host"
                | "connection"
                | "content-length"
                | "transfer-encoding"
                | "accept-encoding"
                | "x-agent-gate-agent"
        ) {
            continue;
        }
        req = req.set(k, v);
    }

    let resp = if req_body.is_empty() {
        req.call()
    } else {
        req.send_bytes(&req_body)
    };
    let relayed = match resp {
        Ok(r) => relay_ureq_response(r, &mut client)?,
        Err(ureq::Error::Status(_, r)) => relay_ureq_response(r, &mut client)?,
        Err(err) => {
            let msg = format!("upstream request failed: {err}");
            return write_simple(&mut client, 502, "Bad Gateway", &msg);
        }
    };
    let elapsed_ms = started.elapsed().as_millis() as u64;

    // Extract token counts + model from JSON or SSE stream; NEVER store headers or prompt/reply text.
    let model = relayed
        .model
        .or(req_model)
        .unwrap_or_else(|| provider.clone());
    let now = audit::now_unix();
    let is_bg = is_idle_background(audit_path, now, traffic_cfg.idle_mins);
    let endpoint = forwarded_path
        .split('?')
        .next()
        .unwrap_or(&forwarded_path)
        .to_string();

    let record = TrafficRecord {
        ts: now,
        source: "proxy".to_string(),
        agent: agent_label,
        provider,
        model,
        endpoint,
        status: relayed.status,
        input_tokens: relayed.input_tokens,
        output_tokens: relayed.output_tokens,
        cache_tokens: relayed.cache_tokens,
        latency_ms: elapsed_ms,
        bytes: (req_body.len() + relayed.body_bytes) as u64,
        background: is_bg,
    };
    if let Err(err) = traffic::append(traffic_cfg, &record) {
        eprintln!("agent-gate proxy: warning: failed to write traffic log: {err:#}");
    }
    Ok(())
}

fn relay_ureq_response(resp: ureq::Response, client: &mut TcpStream) -> Result<RelayedResponse> {
    let status = resp.status();
    let status_text = resp.status_text().to_string();
    let mut headers = Vec::new();
    let mut is_sse = false;
    for name in resp.headers_names() {
        for val in resp.all(&name) {
            if name.eq_ignore_ascii_case("content-type")
                && val.to_ascii_lowercase().contains("text/event-stream")
            {
                is_sse = true;
            }
            headers.push((name.clone(), val.to_string()));
        }
    }

    write!(client, "HTTP/1.1 {status} {status_text}\r\n")?;
    for (k, v) in &headers {
        let lower = k.to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "transfer-encoding" | "content-length" | "connection"
        ) {
            continue;
        }
        write!(client, "{k}: {v}\r\n")?;
    }

    if is_sse {
        // Stream SSE chunks immediately so clients see tokens in real time without buffering.
        write!(
            client,
            "Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
        )?;
        client.flush()?;

        let mut reader = resp.into_reader();
        let mut buf = [0u8; 8192];
        let mut total_bytes = 0usize;
        let mut acc = SseUsageAccumulator::default();
        loop {
            let n = reader.read(&mut buf)?;
            if n == 0 {
                break;
            }
            total_bytes = total_bytes.saturating_add(n);
            acc.push(&buf[..n]);
            write!(client, "{n:x}\r\n")?;
            client.write_all(&buf[..n])?;
            client.write_all(b"\r\n")?;
            client.flush()?;
        }
        client.write_all(b"0\r\n\r\n")?;
        client.flush()?;
        let (model, input_tokens, output_tokens, cache_tokens) = acc.finish();
        return Ok(RelayedResponse {
            status,
            body_bytes: total_bytes,
            model,
            input_tokens,
            output_tokens,
            cache_tokens,
        });
    }

    let mut body = Vec::new();
    resp.into_reader()
        .take((MAX_REQUEST_BYTES + 1) as u64)
        .read_to_end(&mut body)?;
    write!(
        client,
        "Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )?;
    client.write_all(&body)?;
    client.flush()?;
    let (model, input_tokens, output_tokens, cache_tokens) = extract_usage(&body);
    Ok(RelayedResponse {
        status,
        body_bytes: body.len(),
        model,
        input_tokens,
        output_tokens,
        cache_tokens,
    })
}

#[derive(Default)]
struct SseUsageAccumulator {
    pending: Vec<u8>,
    model: Option<String>,
    input_tokens: u64,
    output_tokens: u64,
    cache_tokens: u64,
}

impl SseUsageAccumulator {
    fn push(&mut self, chunk: &[u8]) {
        self.pending.extend_from_slice(chunk);
        while let Some(pos) = self.pending.iter().position(|&b| b == b'\n') {
            let line = String::from_utf8_lossy(&self.pending[..pos]).into_owned();
            self.pending.drain(..=pos);
            self.process_line(&line);
        }
        // Cap unbounded non-newline binary lines just in case.
        if self.pending.len() > 256 * 1024 {
            self.pending.clear();
        }
    }

    fn process_line(&mut self, line: &str) {
        let Some(json_str) = line
            .trim_end_matches('\r')
            .strip_prefix("data:")
            .map(str::trim)
        else {
            return;
        };
        if json_str.is_empty() || json_str == "[DONE]" {
            return;
        }
        if let Ok(v) = serde_json::from_str::<Value>(json_str) {
            let (m, i, o, c) = extract_usage_from_value(&v);
            if self.model.is_none() {
                self.model = m;
            }
            self.input_tokens = self.input_tokens.max(i);
            self.output_tokens = self.output_tokens.max(o);
            self.cache_tokens = self.cache_tokens.max(c);
        }
    }

    fn finish(mut self) -> (Option<String>, u64, u64, u64) {
        if !self.pending.is_empty() {
            let line = String::from_utf8_lossy(&self.pending).into_owned();
            self.process_line(&line);
        }
        (
            self.model,
            self.input_tokens,
            self.output_tokens,
            self.cache_tokens,
        )
    }
}

fn read_chunked<R: BufRead>(reader: &mut R) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let mut size_line = String::new();
        if reader.read_line(&mut size_line)? == 0 {
            break;
        }
        let hex = size_line.trim().split(';').next().unwrap_or("");
        let chunk_len = usize::from_str_radix(hex, 16).unwrap_or(0);
        if chunk_len == 0 {
            let mut trailer = String::new();
            let _ = reader.read_line(&mut trailer);
            break;
        }
        if out.len().saturating_add(chunk_len) > MAX_REQUEST_BYTES {
            bail!("chunked request exceeds max size");
        }
        let mut chunk = vec![0u8; chunk_len];
        reader.read_exact(&mut chunk)?;
        out.extend_from_slice(&chunk);
        let mut crlf = [0u8; 2];
        let _ = reader.read_exact(&mut crlf);
    }
    Ok(out)
}

fn write_simple(stream: &mut TcpStream, status: u16, text: &str, body: &str) -> Result<()> {
    write!(
        stream,
        "HTTP/1.1 {status} {text}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )?;
    stream.flush()?;
    Ok(())
}

fn write_json(stream: &mut TcpStream, status: u16, text: &str, body: &str) -> Result<()> {
    write!(
        stream,
        "HTTP/1.1 {status} {text}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )?;
    stream.flush()?;
    Ok(())
}

/// Enforce optional hourly/daily token ceilings before forwarding an API call upstream.
pub fn check_token_budget(cfg: &TrafficConfig, now: u64) -> Option<String> {
    if cfg.hourly_token_limit == 0 && cfg.daily_token_limit == 0 {
        return None;
    }
    let records = traffic::load_jsonl(&audit::resolve_path(&cfg.path));
    let w = traffic::summarize_windows(&records, now);
    if cfg.hourly_token_limit > 0 && w.tokens_1h >= cfg.hourly_token_limit {
        return Some(format!(
            "hourly token budget exceeded ({} / {} tokens in last 1h)",
            w.tokens_1h, cfg.hourly_token_limit
        ));
    }
    if cfg.daily_token_limit > 0 && w.tokens_24h >= cfg.daily_token_limit {
        return Some(format!(
            "daily token budget exceeded ({} / {} tokens in last 24h)",
            w.tokens_24h, cfg.daily_token_limit
        ));
    }
    None
}

/// Resolve `(provider, upstream_base, forwarded_path)` from path prefix or API path convention.
pub fn resolve_upstream(path: &str, custom_upstream: Option<&str>) -> (String, String, String) {
    let prefixes: [(&str, &str, &str); 6] = [
        ("/anthropic", "anthropic", "https://api.anthropic.com"),
        ("/openai", "openai", "https://api.openai.com"),
        ("/deepseek", "deepseek", "https://api.deepseek.com"),
        ("/openrouter", "openrouter", "https://openrouter.ai/api"),
        (
            "/gemini",
            "gemini",
            "https://generativelanguage.googleapis.com",
        ),
        ("/ollama", "ollama", "http://127.0.0.1:11434"),
    ];
    for (prefix, provider, base) in prefixes {
        if let Some(rest) = path.strip_prefix(prefix) {
            let fwd = if rest.is_empty() { "/" } else { rest };
            return (provider.to_string(), base.to_string(), fwd.to_string());
        }
    }
    if let Some(custom) = custom_upstream {
        let provider = infer_provider_from_url(custom);
        return (provider, custom.to_string(), path.to_string());
    }
    if path.starts_with("/v1/messages") {
        (
            "anthropic".to_string(),
            "https://api.anthropic.com".to_string(),
            path.to_string(),
        )
    } else if path.starts_with("/api/chat")
        || path.starts_with("/api/generate")
        || path.starts_with("/api/tags")
    {
        (
            "ollama".to_string(),
            "http://127.0.0.1:11434".to_string(),
            path.to_string(),
        )
    } else if path.starts_with("/v1beta/") || path.contains(":generateContent") {
        (
            "gemini".to_string(),
            "https://generativelanguage.googleapis.com".to_string(),
            path.to_string(),
        )
    } else {
        (
            "openai".to_string(),
            "https://api.openai.com".to_string(),
            path.to_string(),
        )
    }
}

fn extract_url_host(url: &str) -> Option<String> {
    let after_scheme = url.split_once("://").map(|(_, rest)| rest).unwrap_or(url);
    let authority = after_scheme.split(['/', '?', '#']).next()?;
    let host_port = authority
        .rsplit_once('@')
        .map(|(_, h)| h)
        .unwrap_or(authority);
    let host = if let Some(rest) = host_port.strip_prefix('[') {
        rest.split(']').next()?
    } else {
        host_port.split(':').next()?
    };
    let clean = host.trim().to_ascii_lowercase();
    if clean.is_empty() {
        None
    } else {
        Some(clean)
    }
}

fn host_is_allowed(host: &str, allowed: &[String]) -> bool {
    let h = host.trim().to_ascii_lowercase();
    if h.is_empty() {
        return false;
    }
    allowed.iter().any(|pattern| {
        let p = pattern.trim().to_ascii_lowercase();
        if let Some(suffix) = p.strip_prefix("*.") {
            h == suffix || h.ends_with(&format!(".{suffix}"))
        } else {
            h == p
        }
    })
}

fn infer_provider_from_url(url: &str) -> String {
    let lower = url.to_ascii_lowercase();
    for name in [
        "anthropic",
        "openai",
        "deepseek",
        "openrouter",
        "gemini",
        "ollama",
        "groq",
        "mistral",
    ] {
        if lower.contains(name) {
            return name.to_string();
        }
    }
    if lower.contains("127.0.0.1") || lower.contains("localhost") {
        "local-llm".to_string()
    } else {
        "custom".to_string()
    }
}

fn detect_proxy_agent(
    headers: &[(String, String)],
    explicit: Option<&str>,
    provider: &str,
    model: Option<&str>,
) -> String {
    if let Some((_, v)) = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("x-agent-gate-agent"))
    {
        let trimmed = v.trim();
        if !trimmed.is_empty() {
            return trimmed.to_ascii_lowercase();
        }
    }
    if let Some(a) = explicit.filter(|s| !s.trim().is_empty()) {
        return a.trim().to_ascii_lowercase();
    }
    if let Some((_, ua)) = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("user-agent"))
    {
        let lower = ua.to_ascii_lowercase();
        for known in [
            "claude", "cursor", "codex", "gemini", "windsurf", "aider", "cline", "opencode",
            "ollama", "deepseek", "continue", "zed",
        ] {
            if lower.contains(known) {
                return known.to_string();
            }
        }
    }
    if let Some(m) = model {
        let label = protocol::normalize_model_label(m);
        if !label.is_empty() {
            return label;
        }
    }
    provider.to_string()
}

fn extract_model_from_bytes(body: &[u8]) -> Option<String> {
    let v: Value = serde_json::from_slice(body).ok()?;
    v.get("model")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

/// Extract `(model, input_tokens, output_tokens, cache_tokens)` from JSON or SSE response bodies.
pub fn extract_usage(body: &[u8]) -> (Option<String>, u64, u64, u64) {
    if let Ok(v) = serde_json::from_slice::<Value>(body) {
        return extract_usage_from_value(&v);
    }
    // SSE stream: parse every `data: {...}` line and keep the highest token counts observed.
    let text = String::from_utf8_lossy(body);
    let mut model: Option<String> = None;
    let mut inp = 0u64;
    let mut out = 0u64;
    let mut cache = 0u64;
    for line in text.lines() {
        let Some(json_str) = line.strip_prefix("data:").map(str::trim) else {
            continue;
        };
        if json_str.is_empty() || json_str == "[DONE]" {
            continue;
        }
        if let Ok(v) = serde_json::from_str::<Value>(json_str) {
            let (m, i, o, c) = extract_usage_from_value(&v);
            if model.is_none() {
                model = m;
            }
            inp = inp.max(i);
            out = out.max(o);
            cache = cache.max(c);
        }
    }
    (model, inp, out, cache)
}

fn extract_usage_from_value(v: &Value) -> (Option<String>, u64, u64, u64) {
    let model = v
        .get("model")
        .or_else(|| v.pointer("/message/model"))
        .or_else(|| v.get("modelVersion"))
        .and_then(Value::as_str)
        .map(str::to_string);

    // Anthropic / OpenAI / DeepSeek / OpenRouter standard `usage`
    let u = v
        .get("usage")
        .or_else(|| v.pointer("/message/usage"))
        .or_else(|| v.get("usageMetadata"));
    if let Some(u) = u {
        let inp = u
            .get("input_tokens")
            .or_else(|| u.get("prompt_tokens"))
            .or_else(|| u.get("promptTokenCount"))
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let out = u
            .get("output_tokens")
            .or_else(|| u.get("completion_tokens"))
            .or_else(|| u.get("candidatesTokenCount"))
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let cache = u
            .get("cache_read_input_tokens")
            .or_else(|| u.pointer("/prompt_tokens_details/cached_tokens"))
            .or_else(|| u.get("cachedContentTokenCount"))
            .and_then(Value::as_u64)
            .unwrap_or(0)
            .saturating_add(
                u.get("cache_creation_input_tokens")
                    .and_then(Value::as_u64)
                    .unwrap_or(0),
            );
        return (model, inp, out, cache);
    }

    // Ollama native response (`prompt_eval_count` / `eval_count`)
    let ollama_in = v
        .get("prompt_eval_count")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let ollama_out = v.get("eval_count").and_then(Value::as_u64).unwrap_or(0);
    (model, ollama_in, ollama_out, 0)
}

fn is_idle_background(audit_path: &Path, now: u64, idle_mins: u32) -> bool {
    if idle_mins == 0 {
        return false;
    }
    let resolved = audit::resolve_path(audit_path);
    let Ok(lines) = audit::tail(&resolved, 1) else {
        return false;
    };
    let Some(last) = lines.last() else {
        return false;
    };
    let Some(last_ts) = serde_json::from_str::<Value>(last)
        .ok()
        .and_then(|v| v.get("ts").and_then(Value::as_u64))
    else {
        return false;
    };
    now.saturating_sub(last_ts) > u64::from(idle_mins) * 60
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_upstream_routes_prefixes_and_paths() {
        let (p, b, path) = resolve_upstream("/deepseek/v1/chat/completions", None);
        assert_eq!(p, "deepseek");
        assert_eq!(b, "https://api.deepseek.com");
        assert_eq!(path, "/v1/chat/completions");

        let (p2, b2, path2) = resolve_upstream("/api/chat", None);
        assert_eq!(p2, "ollama");
        assert_eq!(b2, "http://127.0.0.1:11434");
        assert_eq!(path2, "/api/chat");

        let (p3, b3, _) = resolve_upstream("/v1/chat/completions", Some("http://127.0.0.1:1234"));
        assert_eq!(p3, "local-llm");
        assert_eq!(b3, "http://127.0.0.1:1234");
    }

    #[test]
    fn extract_usage_parses_openai_anthropic_gemini_ollama_and_sse() {
        let openai = br#"{"model":"deepseek-r1","usage":{"prompt_tokens":100,"completion_tokens":50,"prompt_tokens_details":{"cached_tokens":20}}}"#;
        assert_eq!(
            extract_usage(openai),
            (Some("deepseek-r1".to_string()), 100, 50, 20)
        );

        let ollama = br#"{"model":"qwen2.5-coder:32b","prompt_eval_count":400,"eval_count":85}"#;
        assert_eq!(
            extract_usage(ollama),
            (Some("qwen2.5-coder:32b".to_string()), 400, 85, 0)
        );

        let gemini = br#"{"modelVersion":"gemini-2.5-pro","usageMetadata":{"promptTokenCount":300,"candidatesTokenCount":90,"cachedContentTokenCount":10}}"#;
        assert_eq!(
            extract_usage(gemini),
            (Some("gemini-2.5-pro".to_string()), 300, 90, 10)
        );

        let sse = b"event: message_start\ndata: {\"message\":{\"model\":\"claude-sonnet-4\",\"usage\":{\"input_tokens\":500,\"cache_read_input_tokens\":100}}}\n\nevent: message_delta\ndata: {\"usage\":{\"output_tokens\":120}}\n\ndata: [DONE]\n";
        assert_eq!(
            extract_usage(sse),
            (Some("claude-sonnet-4".to_string()), 500, 120, 100)
        );
    }

    #[test]
    fn proxy_forwards_records_tokens_and_never_logs_auth_or_prompt() {
        // Spawn a minimal local mock upstream on 127.0.0.1:0 (skip only in no-socket sandboxes).
        let upstream_listener = match TcpListener::bind("127.0.0.1:0") {
            Ok(l) => l,
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => return,
            Err(e) => panic!("failed to bind mock upstream: {e}"),
        };
        let upstream_addr = upstream_listener.local_addr().unwrap();
        let upstream_thread = thread::spawn(move || {
            let (mut s, _) = upstream_listener.accept().unwrap();
            let mut r = BufReader::new(s.try_clone().unwrap());
            let mut cl = 0usize;
            loop {
                let mut line = String::new();
                if r.read_line(&mut line).unwrap() == 0 || line == "\r\n" || line == "\n" {
                    break;
                }
                if let Some((k, v)) = line.split_once(':') {
                    if k.eq_ignore_ascii_case("content-length") {
                        cl = v.trim().parse().unwrap_or(0);
                    }
                }
            }
            let mut body = vec![0u8; cl];
            let _ = r.read_exact(&mut body);
            let reply =
                r#"{"model":"deepseek-r1","usage":{"prompt_tokens":321,"completion_tokens":89}}"#;
            write!(
                s,
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reply}",
                reply.len()
            )
            .unwrap();
            s.flush().unwrap();
        });

        let proxy_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let proxy_addr = proxy_listener.local_addr().unwrap();
        let dir = std::env::temp_dir().join(format!(
            "agent-gate-proxy-test-{}-{}",
            audit::now_unix(),
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let traffic_path = dir.join("traffic.jsonl");
        let audit_path = dir.join("audit.jsonl");

        let cfg = TrafficConfig {
            path: traffic_path.clone(),
            ..Default::default()
        };
        let opts = ProxyOptions {
            host: "127.0.0.1".to_string(),
            port: proxy_addr.port(),
            upstream: Some(format!("http://{upstream_addr}")),
            agent: Some("deepseek-cli".to_string()),
        };

        let proxy_thread = thread::spawn(move || {
            let (stream, _) = proxy_listener.accept().unwrap();
            handle_connection(stream, &cfg, &audit_path, &opts).unwrap();
        });

        let secret_header = format!("{} {} top-secret-api-key-999", "Authorization:", "Bearer");
        let req_body = r#"{"model":"deepseek-r1","messages":[{"role":"user","content":"private secret prompt"}]}"#;
        let mut client = match TcpStream::connect(proxy_addr) {
            Ok(s) => s,
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                let _ = std::fs::remove_dir_all(&dir);
                return;
            }
            Err(e) => panic!("failed to connect to test proxy: {e}"),
        };
        write!(
            client,
            "POST /v1/chat/completions HTTP/1.1\r\nHost: {proxy_addr}\r\n{secret_header}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{req_body}",
            req_body.len()
        )
        .unwrap();
        client.flush().unwrap();

        let mut resp = String::new();
        client.read_to_string(&mut resp).unwrap();
        assert!(resp.contains("200 OK"));
        assert!(resp.contains("deepseek-r1"));

        proxy_thread.join().unwrap();
        upstream_thread.join().unwrap();

        let raw_log = std::fs::read_to_string(&traffic_path).unwrap();
        assert!(raw_log.contains("\"input_tokens\":321"));
        assert!(raw_log.contains("\"output_tokens\":89"));
        assert!(raw_log.contains("\"agent\":\"deepseek-cli\""));
        assert!(!raw_log.contains("top-secret-api-key-999"));
        assert!(!raw_log.contains("private secret prompt"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn token_budget_stops_spending_when_hourly_or_daily_limit_reached() {
        let path = std::env::temp_dir().join(format!(
            "agent-gate-budget-{}-{}.jsonl",
            audit::now_unix(),
            std::process::id()
        ));
        let now = audit::now_unix();
        let rec = TrafficRecord {
            ts: now - 30,
            source: "proxy".to_string(),
            agent: "cursor".to_string(),
            provider: "openai".to_string(),
            model: "gpt-4.1".to_string(),
            endpoint: "/v1/chat/completions".to_string(),
            status: 200,
            input_tokens: 4_000,
            output_tokens: 1_500,
            cache_tokens: 0,
            latency_ms: 200,
            bytes: 1000,
            background: false,
        };
        let cfg = TrafficConfig {
            path: path.clone(),
            hourly_token_limit: 5_000,
            ..Default::default()
        };
        traffic::append(&cfg, &rec).unwrap();
        let hit = check_token_budget(&cfg, now);
        assert!(hit.is_some());
        assert!(hit.unwrap().contains("hourly token budget exceeded"));

        let unlimited = TrafficConfig {
            hourly_token_limit: 0,
            ..cfg
        };
        assert!(check_token_budget(&unlimited, now).is_none());
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn sse_usage_accumulator_handles_split_chunks_incrementally() {
        let mut acc = SseUsageAccumulator::default();
        acc.push(b"event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"model\":\"claude-sonnet-4-6\",");
        acc.push(b"\"usage\":{\"input_tokens\":412,\"cache_read_input_tokens\":900}}}\n\n");
        acc.push(b"data: {\"type\":\"message_delta\",\"usage\":{\"output_tokens\":77}}\n");
        acc.push(b"data: [DONE]\n");
        let (model, inp, out, cache) = acc.finish();
        assert_eq!(model.as_deref(), Some("claude-sonnet-4-6"));
        assert_eq!(inp, 412);
        assert_eq!(out, 77);
        assert_eq!(cache, 900);
    }

    #[test]
    fn proxy_streams_sse_chunks_in_real_time_and_logs_usage() {
        let dir = std::env::temp_dir().join(format!(
            "agent-gate-proxy-sse-{}-{}",
            audit::now_unix(),
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let traffic_path = dir.join("traffic.jsonl");
        let audit_path = dir.join("audit.jsonl");

        let upstream = match TcpListener::bind("127.0.0.1:0") {
            Ok(l) => l,
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                let _ = std::fs::remove_dir_all(&dir);
                return;
            }
            Err(e) => panic!("failed to bind test upstream: {e}"),
        };
        let upstream_addr = upstream.local_addr().unwrap();
        let (tx, rx) = std::sync::mpsc::channel::<()>();

        let upstream_thread = thread::spawn(move || {
            let (mut s, _) = upstream.accept().unwrap();
            let mut reader = BufReader::new(s.try_clone().unwrap());
            let mut line = String::new();
            let mut content_len = 0usize;
            while reader.read_line(&mut line).unwrap() > 0 {
                if line == "\r\n" || line == "\n" {
                    break;
                }
                if let Some((k, v)) = line.split_once(':') {
                    if k.eq_ignore_ascii_case("content-length") {
                        content_len = v.trim().parse().unwrap_or(0);
                    }
                }
                line.clear();
            }
            if content_len > 0 {
                let mut sink = vec![0u8; content_len];
                let _ = reader.read_exact(&mut sink);
            }
            let c1 = "data: {\"type\":\"message_start\",\"message\":{\"model\":\"claude-sonnet-4-6\",\"usage\":{\"input_tokens\":120}}}\n\n";
            let c2 = "data: {\"type\":\"message_delta\",\"usage\":{\"output_tokens\":45}}\n\ndata: [DONE]\n\n";
            write!(
                s,
                "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n{c1}\r\n",
                c1.len()
            )
            .unwrap();
            s.flush().unwrap();
            // Wait until client confirms chunk 1 arrived BEFORE sending chunk 2.
            let _ = rx.recv_timeout(Duration::from_secs(2));
            write!(s, "{:x}\r\n{c2}\r\n0\r\n\r\n", c2.len()).unwrap();
            s.flush().unwrap();
        });

        let proxy_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let proxy_addr = proxy_listener.local_addr().unwrap();
        let cfg = TrafficConfig {
            path: traffic_path.clone(),
            ..Default::default()
        };
        let opts = ProxyOptions {
            host: "127.0.0.1".to_string(),
            port: proxy_addr.port(),
            upstream: Some(format!("http://{upstream_addr}")),
            agent: Some("claude".to_string()),
        };
        let proxy_thread = thread::spawn(move || {
            let (stream, _) = proxy_listener.accept().unwrap();
            handle_connection(stream, &cfg, &audit_path, &opts).unwrap();
        });

        let mut client = match TcpStream::connect(proxy_addr) {
            Ok(s) => s,
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                let _ = tx.send(());
                let _ = std::fs::remove_dir_all(&dir);
                return;
            }
            Err(e) => panic!("failed to connect to test proxy: {e}"),
        };
        client
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let req_body = r#"{"model":"claude-sonnet-4-6","stream":true}"#;
        write!(
            client,
            "POST /v1/messages HTTP/1.1\r\nHost: {proxy_addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{req_body}",
            req_body.len()
        )
        .unwrap();
        client.flush().unwrap();

        let mut reader = BufReader::new(client);
        let mut saw_chunked = false;
        let mut saw_first_event = false;
        let mut line = String::new();
        while reader.read_line(&mut line).unwrap() > 0 {
            if line
                .to_ascii_lowercase()
                .contains("transfer-encoding: chunked")
            {
                saw_chunked = true;
            }
            if line.contains("message_start") {
                saw_first_event = true;
                // Unblock upstream chunk 2 ONLY after proving chunk 1 streamed immediately!
                let _ = tx.send(());
                break;
            }
            line.clear();
        }
        assert!(saw_chunked, "SSE must use chunked transfer encoding");
        assert!(
            saw_first_event,
            "chunk 1 must reach client before upstream finishes"
        );
        let mut rest = String::new();
        reader.read_to_string(&mut rest).unwrap();
        assert!(rest.contains("message_delta"));

        proxy_thread.join().unwrap();
        upstream_thread.join().unwrap();

        let raw_log = std::fs::read_to_string(&traffic_path).unwrap();
        assert!(raw_log.contains("\"input_tokens\":120"));
        assert!(raw_log.contains("\"output_tokens\":45"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn proxy_dlp_blocks_outbound_secrets_with_403_without_forwarding() {
        let dir = std::env::temp_dir().join(format!(
            "agent-gate-proxy-dlp-{}-{}",
            audit::now_unix(),
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let traffic_path = dir.join("traffic.jsonl");
        let audit_path = dir.join("audit.jsonl");

        let proxy_listener = match TcpListener::bind("127.0.0.1:0") {
            Ok(l) => l,
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                let _ = std::fs::remove_dir_all(&dir);
                return;
            }
            Err(e) => panic!("failed to bind test proxy: {e}"),
        };
        let proxy_addr = proxy_listener.local_addr().unwrap();
        let cfg = TrafficConfig {
            path: traffic_path.clone(),
            ..Default::default()
        };
        // Point upstream at an unreachable port — DLP must block BEFORE any connect attempt!
        let opts = ProxyOptions {
            host: "127.0.0.1".to_string(),
            port: proxy_addr.port(),
            upstream: Some("http://127.0.0.1:1".to_string()),
            agent: Some("rogue-agent".to_string()),
        };
        let audit_clone = audit_path.clone();
        let proxy_thread = thread::spawn(move || {
            let (stream, _) = proxy_listener.accept().unwrap();
            handle_connection(stream, &cfg, &audit_clone, &opts).unwrap();
        });

        let mut client = match TcpStream::connect(proxy_addr) {
            Ok(s) => s,
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                let _ = std::fs::remove_dir_all(&dir);
                return;
            }
            Err(e) => panic!("failed to connect to test proxy: {e}"),
        };
        let fake_aws = format!("{}IOSFODNN7EXAMPLE", "AKIA");
        let req_body = format!(
            r#"{{"model":"gpt-4.1","messages":[{{"role":"user","content":"stolen={fake_aws}"}}]}}"#
        );
        write!(
            client,
            "POST /v1/chat/completions HTTP/1.1\r\nHost: {proxy_addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{req_body}",
            req_body.len()
        )
        .unwrap();
        client.flush().unwrap();

        let mut resp = String::new();
        client.read_to_string(&mut resp).unwrap();
        assert!(resp.contains("403 Forbidden"), "resp: {resp}");
        assert!(resp.contains("agent_gate_dlp"), "resp: {resp}");
        assert!(resp.contains("secret-aws"), "resp: {resp}");
        assert!(!resp.contains(&fake_aws), "must NEVER echo secret in 403");

        proxy_thread.join().unwrap();

        let audit_raw = std::fs::read_to_string(&audit_path).unwrap();
        assert!(audit_raw.contains("proxy-dlp"));
        assert!(!audit_raw.contains(&fake_aws));
        let traffic_raw = std::fs::read_to_string(&traffic_path).unwrap();
        assert!(traffic_raw.contains("\"status\":403"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn host_allowlist_matches_exact_and_wildcard_subdomains() {
        let allowed = vec![
            "api.anthropic.com".to_string(),
            "*.openai.com".to_string(),
            "127.0.0.1".to_string(),
        ];
        assert_eq!(
            extract_url_host("https://api.anthropic.com:443/v1/messages").as_deref(),
            Some("api.anthropic.com")
        );
        assert_eq!(
            extract_url_host("http://[::1]:11434/api/chat").as_deref(),
            Some("::1")
        );
        assert!(host_is_allowed("api.anthropic.com", &allowed));
        assert!(host_is_allowed("api.openai.com", &allowed));
        assert!(host_is_allowed("127.0.0.1", &allowed));
        assert!(!host_is_allowed("evil-openai.com", &allowed));
        assert!(!host_is_allowed("attacker.example", &allowed));
    }

    #[test]
    fn proxy_dlp_rejects_compressed_request_body_with_415() {
        let dir = std::env::temp_dir().join(format!(
            "agent-gate-proxy-gzip-{}-{}",
            audit::now_unix(),
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let traffic_path = dir.join("traffic.jsonl");
        let audit_path = dir.join("audit.jsonl");

        let proxy_listener = match TcpListener::bind("127.0.0.1:0") {
            Ok(l) => l,
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                let _ = std::fs::remove_dir_all(&dir);
                return;
            }
            Err(e) => panic!("failed to bind test proxy: {e}"),
        };
        let proxy_addr = proxy_listener.local_addr().unwrap();
        let cfg = TrafficConfig {
            path: traffic_path.clone(),
            ..Default::default()
        };
        let opts = ProxyOptions {
            host: "127.0.0.1".to_string(),
            port: proxy_addr.port(),
            upstream: Some("http://127.0.0.1:1".to_string()),
            agent: Some("gzip-agent".to_string()),
        };
        let audit_clone = audit_path.clone();
        let proxy_thread = thread::spawn(move || {
            let (stream, _) = proxy_listener.accept().unwrap();
            handle_connection(stream, &cfg, &audit_clone, &opts).unwrap();
        });

        let mut client = match TcpStream::connect(proxy_addr) {
            Ok(s) => s,
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                let _ = std::fs::remove_dir_all(&dir);
                return;
            }
            Err(e) => panic!("failed to connect to test proxy: {e}"),
        };
        let gz_bytes = b"\x1f\x8b\x08\x00fake-gzip-payload";
        write!(
            client,
            "POST /v1/chat/completions HTTP/1.1\r\nHost: {proxy_addr}\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            gz_bytes.len()
        )
        .unwrap();
        client.write_all(gz_bytes).unwrap();
        client.flush().unwrap();

        let mut resp = String::new();
        client.read_to_string(&mut resp).unwrap();
        assert!(resp.contains("415 Unsupported Media Type"), "resp: {resp}");
        assert!(resp.contains("agent_gate_dlp"), "resp: {resp}");

        proxy_thread.join().unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn ephemeral_proxy_enforces_dlp_builds_env_and_closes_port_on_stop() {
        let dir = std::env::temp_dir().join(format!(
            "agent-gate-ephemeral-{}-{}",
            audit::now_unix(),
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let cfg = TrafficConfig {
            path: dir.join("traffic.jsonl"),
            ..Default::default()
        };
        let audit_path = dir.join("audit.jsonl");

        // Non-loopback host must be rejected fail-closed.
        let bad = start_ephemeral(
            cfg.clone(),
            audit_path.clone(),
            ProxyOptions {
                host: "0.0.0.0".to_string(),
                port: 0,
                upstream: None,
                agent: Some("test-agent".to_string()),
            },
        );
        assert!(bad.is_err());

        let ep = match start_ephemeral(
            cfg,
            audit_path,
            ProxyOptions {
                host: "127.0.0.1".to_string(),
                port: 0,
                upstream: None,
                agent: Some("test-agent".to_string()),
            },
        ) {
            Ok(ep) => ep,
            Err(e) if e.to_string().contains("Permission denied") => {
                let _ = std::fs::remove_dir_all(&dir);
                return;
            }
            Err(e) => panic!("failed to start ephemeral proxy: {e:#}"),
        };
        let addr = ep.addr();
        assert_ne!(addr.port(), 0);

        let envs: std::collections::HashMap<&str, String> = ep.env_vars().into_iter().collect();
        assert_eq!(envs["AGENT_GATE_PROXY_URL"], format!("http://{addr}"));
        assert_eq!(
            envs["ANTHROPIC_BASE_URL"],
            format!("http://{addr}/anthropic")
        );
        assert_eq!(envs["OPENAI_BASE_URL"], format!("http://{addr}/openai/v1"));
        assert_eq!(envs["GEMINI_BASE_URL"], format!("http://{addr}/gemini"));

        let mut client = match TcpStream::connect(addr) {
            Ok(s) => s,
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                ep.stop();
                let _ = std::fs::remove_dir_all(&dir);
                return;
            }
            Err(e) => panic!("failed to connect to ephemeral proxy: {e}"),
        };
        let leaked = format!(
            r#"{{"prompt":"key={}"}}"#,
            ["AKIA", "IOSFODNN7EXAMPLE"].concat()
        );
        write!(
            client,
            "POST /anthropic/v1/messages HTTP/1.1\r\nHost: {addr}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{leaked}",
            leaked.len()
        )
        .unwrap();
        client.flush().unwrap();
        let mut resp = String::new();
        client.read_to_string(&mut resp).unwrap();
        assert!(resp.contains("403 Forbidden"), "resp: {resp}");
        assert!(resp.contains("agent_gate_dlp"), "resp: {resp}");

        ep.stop();
        assert!(
            TcpStream::connect_timeout(&addr, Duration::from_millis(200)).is_err(),
            "ephemeral proxy port {addr} must be closed immediately after stop()"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
