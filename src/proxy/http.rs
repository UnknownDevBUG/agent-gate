//! HTTP/1.1 request parsing, upstream routing, streaming SSE relay, and response writing.

use std::io::{Read, Write};
use std::net::TcpStream;

use anyhow::Result;
use serde_json::Value;

use crate::http_wire::{self, HttpReadOutcome};
use crate::protocol;

use super::usage::{extract_usage, SseUsageAccumulator};

pub(super) const MAX_REQUEST_BYTES: usize = 32 * 1024 * 1024;

pub(super) struct ParsedRequest {
    pub method: String,
    pub raw_path: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

pub(super) struct RelayedResponse {
    pub status: u16,
    pub body_bytes: usize,
    pub model: Option<String>,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub cache_tokens: u64,
}

/// Parse an HTTP/1.1 request from `client` via shared `httparse`-backed `http_wire`.
pub(super) fn read_http_request(client: &mut TcpStream) -> Result<Option<ParsedRequest>> {
    match http_wire::read_http1_request(client, MAX_REQUEST_BYTES)? {
        HttpReadOutcome::Eof => Ok(None),
        HttpReadOutcome::Malformed => {
            write_simple(client, 400, "Bad Request", "malformed HTTP request")?;
            Ok(None)
        }
        HttpReadOutcome::TooLarge => {
            write_simple(client, 413, "Payload Too Large", "request too large")?;
            Ok(None)
        }
        HttpReadOutcome::Ready(req) => Ok(Some(ParsedRequest {
            method: req.method,
            raw_path: req.path,
            headers: req.headers,
            body: req.body,
        })),
    }
}

pub(super) fn relay_ureq_response(
    resp: ureq::Response,
    client: &mut TcpStream,
) -> Result<RelayedResponse> {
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

pub(super) fn write_simple(
    stream: &mut TcpStream,
    status: u16,
    text: &str,
    body: &str,
) -> Result<()> {
    write!(
        stream,
        "HTTP/1.1 {status} {text}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )?;
    stream.flush()?;
    Ok(())
}

pub(super) fn write_json(
    stream: &mut TcpStream,
    status: u16,
    text: &str,
    body: &str,
) -> Result<()> {
    write!(
        stream,
        "HTTP/1.1 {status} {text}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )?;
    stream.flush()?;
    Ok(())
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

/// Extract normalized lowercase host from an HTTP(S) URL or `host:port` authority.
pub fn extract_url_host(url: &str) -> Option<String> {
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

/// Match `host` against an allowlist supporting exact names and `*.domain.tld` wildcards.
pub fn host_is_allowed(host: &str, allowed: &[String]) -> bool {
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

pub(super) fn detect_proxy_agent(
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

pub(super) fn extract_model_from_bytes(body: &[u8]) -> Option<String> {
    let v: Value = serde_json::from_slice(body).ok()?;
    v.get("model")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}
