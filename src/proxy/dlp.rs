//! Outbound proxy enforcement: upstream host allowlist, secret DLP, and block telemetry.

use std::net::TcpStream;
use std::path::Path;

use anyhow::Result;

use crate::config::{AuditConfig, TrafficConfig};
use crate::traffic::TrafficRecord;
use crate::{audit, traffic};

use super::http::{extract_url_host, host_is_allowed, write_json};
use super::usage::is_idle_background;

pub(super) struct DlpContext<'a> {
    pub traffic_cfg: &'a TrafficConfig,
    pub audit_path: &'a Path,
    pub agent_label: &'a str,
    pub provider: &'a str,
    pub req_model: Option<&'a str>,
    pub endpoint: &'a str,
    pub body_len: usize,
}

pub(super) struct BlockEvent<'a> {
    pub rule: &'a str,
    pub error_type: &'a str,
    pub status: u16,
    pub status_text: &'a str,
    pub reason: &'a str,
    pub command: String,
    pub client_message: String,
}

/// Record a blocked proxy request in both `audit.jsonl` and `traffic.jsonl` and emit a JSON response.
pub(super) fn write_block_response(
    client: &mut TcpStream,
    ctx: &DlpContext<'_>,
    ev: &BlockEvent<'_>,
) -> Result<()> {
    let now = audit::now_unix();
    let audit_cfg = AuditConfig {
        path: ctx.audit_path.to_path_buf(),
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
            agent: Some(ctx.agent_label.to_string()),
            tool: Some("http_request".to_string()),
            latency_ms: Some(0),
            rule: Some(ev.rule.to_string()),
            reason: Some(ev.reason.to_string()),
            command: Some(ev.command.clone()),
        },
    );
    let _ = traffic::append(
        ctx.traffic_cfg,
        &TrafficRecord {
            ts: now,
            source: "proxy".to_string(),
            agent: ctx.agent_label.to_string(),
            provider: ctx.provider.to_string(),
            model: ctx.req_model.unwrap_or(ctx.provider).to_string(),
            endpoint: ctx.endpoint.to_string(),
            status: ev.status,
            input_tokens: 0,
            output_tokens: 0,
            cache_tokens: 0,
            latency_ms: 0,
            bytes: ctx.body_len as u64,
            background: is_idle_background(ctx.audit_path, now, ctx.traffic_cfg.idle_mins),
        },
    );
    let body = serde_json::json!({
        "error": {
            "type": ev.error_type,
            "message": ev.client_message,
        }
    })
    .to_string();
    write_json(client, ev.status, ev.status_text, &body)
}

/// Returns `Ok(true)` if the request was blocked by `traffic.allowed_hosts`.
pub(super) fn enforce_host_allowlist(
    client: &mut TcpStream,
    ctx: &DlpContext<'_>,
    target_url: &str,
) -> Result<bool> {
    if ctx.traffic_cfg.allowed_hosts.is_empty() {
        return Ok(false);
    }
    let host = extract_url_host(target_url).unwrap_or_default();
    if host_is_allowed(&host, &ctx.traffic_cfg.allowed_hosts) {
        return Ok(false);
    }
    let reason = format!("upstream host '{host}' not in traffic.allowed_hosts");
    let ev = BlockEvent {
        rule: "proxy-egress",
        error_type: "agent_gate_egress",
        status: 403,
        status_text: "Forbidden",
        reason: &reason,
        command: format!("{host}{}", ctx.endpoint),
        client_message: format!("agent-gate: {reason}"),
    };
    write_block_response(client, ctx, &ev)?;
    Ok(true)
}

/// Returns `Ok(true)` if the request was blocked by outbound secret DLP (or compressed-body fail-closed).
pub(super) fn enforce_outbound_dlp(
    client: &mut TcpStream,
    ctx: &DlpContext<'_>,
    headers: &[(String, String)],
    req_body: &[u8],
) -> Result<bool> {
    if !ctx.traffic_cfg.block_secrets || req_body.is_empty() {
        return Ok(false);
    }

    // Fail closed on compressed request bodies (gzip/br/deflate) when DLP is enabled so
    // secrets cannot bypass text scanning via Content-Encoding compression.
    if let Some((_, enc)) = headers.iter().find(|(k, v)| {
        k.eq_ignore_ascii_case("content-encoding")
            && !v.trim().is_empty()
            && !v.trim().eq_ignore_ascii_case("identity")
    }) {
        let reason = format!(
            "compressed request body (Content-Encoding: {}) cannot be inspected by outbound DLP",
            enc.trim()
        );
        let ev = BlockEvent {
            rule: "proxy-dlp",
            error_type: "agent_gate_dlp",
            status: 415,
            status_text: "Unsupported Media Type",
            reason: &reason,
            command: ctx.endpoint.to_string(),
            client_message: format!("agent-gate: {reason}"),
        };
        write_block_response(client, ctx, &ev)?;
        return Ok(true);
    }

    let body_text = String::from_utf8_lossy(req_body);
    let secret_rules = crate::scan::find_secret_rules(&body_text);
    if secret_rules.is_empty() {
        return Ok(false);
    }
    let rule_list = secret_rules.join(", ");
    let dlp_reason = format!("outbound secret detected ({rule_list})");
    let ev = BlockEvent {
        rule: "proxy-dlp",
        error_type: "agent_gate_dlp",
        status: 403,
        status_text: "Forbidden",
        reason: &dlp_reason,
        command: ctx.endpoint.to_string(),
        client_message: format!("agent-gate: outbound request blocked — {dlp_reason}"),
    };
    write_block_response(client, ctx, &ev)?;
    Ok(true)
}
