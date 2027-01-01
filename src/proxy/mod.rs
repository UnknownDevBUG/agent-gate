//! Opt-in local HTTP/1.1 reverse proxy (`agent-gate proxy` / `agent-gate run --proxy`)
//! for capturing outbound AI API calls, enforcing outbound DLP/allowlists, injecting
//! brokered credentials, and tracking token usage without root-CA MITM.
//!
//! Binds strictly to loopback (`127.0.0.1`, `localhost`, or `::1`). Strips all
//! authentication headers before logging and records metadata + token counts only.

mod dlp;
mod http;
pub(crate) mod usage;

#[cfg(test)]
mod tests;

use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};

use crate::broker::SecretBroker;
use crate::config::{Config, TrafficConfig};
use crate::traffic::TrafficRecord;
use crate::{audit, traffic};

pub use http::{extract_url_host, host_is_allowed, resolve_upstream};
pub use usage::check_token_budget;
#[cfg(test)]
pub use usage::extract_usage;

#[derive(Debug, Clone)]
pub struct ProxyOptions {
    pub host: String,
    pub port: u16,
    /// Optional default upstream base URL (e.g. `https://api.deepseek.com` or `http://127.0.0.1:1234`).
    pub upstream: Option<String>,
    /// Optional label recorded as `agent` when caller doesn't send `x-agent-gate-agent`.
    pub agent: Option<String>,
    /// Optional in-memory secret broker for swapping `AG_TOK_*` dummy tokens on bound hosts.
    pub broker: Option<Arc<SecretBroker>>,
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

fn validate_loopback(host: &str) -> Result<()> {
    if host != "127.0.0.1" && host != "localhost" && host != "::1" {
        bail!("refusing to bind proxy to non-loopback address '{host}'");
    }
    Ok(())
}

/// Bind an ephemeral loopback proxy (`127.0.0.1:0` when `opts.port == 0`) on a background thread.
pub fn start_ephemeral(
    traffic_cfg: TrafficConfig,
    audit_path: PathBuf,
    opts: ProxyOptions,
) -> Result<EphemeralProxy> {
    validate_loopback(&opts.host)?;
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
    validate_loopback(&opts.host)?;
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
    audit_path: PathBuf,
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

    let Some(parsed) = http::read_http_request(&mut client)? else {
        return Ok(());
    };

    let (provider, upstream_base, forwarded_path) =
        resolve_upstream(&parsed.raw_path, opts.upstream.as_deref());
    let target_url = format!("{}{}", upstream_base.trim_end_matches('/'), forwarded_path);

    if let Some(reason) = check_token_budget(traffic_cfg, audit::now_unix()) {
        let audit_cfg = crate::config::AuditConfig {
            path: audit_path.to_path_buf(),
            ..Default::default()
        };
        let _ = audit::append(
            &audit_cfg,
            &audit::Record {
                ts: audit::now_unix(),
                action: "block".to_string(),
                mode: "enforce".to_string(),
                request_id: Some(crate::security::generate_request_id()),
                source: Some("proxy".to_string()),
                agent: opts.agent.clone().or_else(|| Some(provider.clone())),
                tool: Some("http_request".to_string()),
                latency_ms: Some(0),
                rule: Some("proxy-cost-cap".to_string()),
                reason: Some(reason.clone()),
                command: Some(forwarded_path.clone()),
            },
        );
        let body = serde_json::json!({
            "error": {
                "type": "rate_limit_error",
                "message": format!("agent-gate: {reason}")
            }
        })
        .to_string();
        return http::write_json(&mut client, 429, "Too Many Requests", &body);
    }

    let req_model = http::extract_model_from_bytes(&parsed.body);
    let agent_label = http::detect_proxy_agent(
        &parsed.headers,
        opts.agent.as_deref(),
        &provider,
        req_model.as_deref(),
    );
    let endpoint = forwarded_path
        .split('?')
        .next()
        .unwrap_or(&forwarded_path)
        .to_string();

    let ctx = dlp::DlpContext {
        traffic_cfg,
        audit_path,
        agent_label: &agent_label,
        provider: &provider,
        req_model: req_model.as_deref(),
        endpoint: &endpoint,
        body_len: parsed.body.len(),
    };

    if dlp::enforce_host_allowlist(&mut client, &ctx, &target_url)? {
        return Ok(());
    }
    if dlp::enforce_outbound_dlp(&mut client, &ctx, &parsed.headers, &parsed.body)? {
        return Ok(());
    }

    // Secret Broker (ASI03): swap ephemeral `AG_TOK_*` dummy tokens strictly for bound upstream hosts.
    let (outbound_headers, outbound_target_url) = if let Some(broker) = opts.broker.as_deref() {
        let upstream_host = extract_url_host(&target_url).unwrap_or_default();
        match broker.resolve_request(
            &upstream_host,
            &parsed.headers,
            &forwarded_path,
            &parsed.body,
        ) {
            Ok(resolved) => (
                resolved.headers,
                format!(
                    "{}{}",
                    upstream_base.trim_end_matches('/'),
                    resolved.forwarded_path
                ),
            ),
            Err(violation) => {
                let ev = dlp::BlockEvent {
                    rule: "proxy-broker",
                    error_type: "agent_gate_broker",
                    status: 403,
                    status_text: "Forbidden",
                    reason: &violation.reason,
                    command: format!("{upstream_host}{endpoint}"),
                    client_message: format!("agent-gate: {}", violation.reason),
                };
                return dlp::write_block_response(&mut client, &ctx, &ev);
            }
        }
    } else {
        (parsed.headers, target_url)
    };

    let started = Instant::now();
    let http_agent = ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_secs(15))
        .timeout_read(Duration::from_secs(300))
        .build();
    let mut req = http_agent.request(&parsed.method, &outbound_target_url);
    for (k, v) in &outbound_headers {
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

    let resp = if parsed.body.is_empty() {
        req.call()
    } else {
        req.send_bytes(&parsed.body)
    };
    let relayed = match resp {
        Ok(r) => http::relay_ureq_response(r, &mut client)?,
        Err(ureq::Error::Status(_, r)) => http::relay_ureq_response(r, &mut client)?,
        Err(err) => {
            let msg = format!("upstream request failed: {err}");
            return http::write_simple(&mut client, 502, "Bad Gateway", &msg);
        }
    };
    let elapsed_ms = started.elapsed().as_millis() as u64;

    // Extract token counts + model from JSON or SSE stream; NEVER store headers or prompt/reply text.
    let model = relayed
        .model
        .or(req_model)
        .unwrap_or_else(|| provider.clone());
    let now = audit::now_unix();
    let is_bg = usage::is_idle_background(audit_path, now, traffic_cfg.idle_mins);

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
        bytes: (parsed.body.len() + relayed.body_bytes) as u64,
        background: is_bg,
    };
    if let Err(err) = traffic::append(traffic_cfg, &record) {
        eprintln!("agent-gate proxy: warning: failed to write traffic log: {err:#}");
    }
    Ok(())
}
