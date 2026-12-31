//! Upstream response relay (JSON + Streamable-HTTP/SSE), rug-pull tracking, and output injection scanning.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;

use anyhow::Result;
use serde_json::Value;

use crate::config::{Action, Config, Mode};
use crate::mcp::mcp_block_response;
use crate::mcp_extract::collect_string_leaves;
use crate::policy::Evaluation;
use crate::scan::Severity;
use crate::{alerts, audit, scan, security, taint};

use super::{ParsedHttpRequest, SharedState, MAX_HTTP_MCP_BYTES};

pub(super) fn read_http_request(client: &mut TcpStream) -> Result<Option<ParsedHttpRequest>> {
    let mut reader = BufReader::new(client.try_clone()?);
    let mut req_line = String::new();
    if reader.read_line(&mut req_line)? == 0 {
        return Ok(None);
    }
    let parts: Vec<&str> = req_line.split_whitespace().collect();
    if parts.len() < 2 {
        write_json_response(
            client,
            400,
            "Bad Request",
            &mcp_error_json(&Value::Null, -32600, "malformed HTTP request"),
        )?;
        return Ok(None);
    }
    let method = parts[0].to_string();
    let path = parts[1].to_string();

    let mut headers = Vec::new();
    let mut content_length: usize = 0;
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
            }
            headers.push((key, val));
        }
    }

    if content_length > MAX_HTTP_MCP_BYTES {
        write_json_response(
            client,
            413,
            "Payload Too Large",
            &mcp_error_json(&Value::Null, -32600, "MCP request exceeds 4 MiB limit"),
        )?;
        return Ok(None);
    }
    let mut body = vec![0u8; content_length];
    if content_length > 0 {
        reader.read_exact(&mut body)?;
    }
    Ok(Some(ParsedHttpRequest {
        method,
        path,
        headers,
        body,
    }))
}

pub(super) fn write_json_response(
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

pub(super) fn mcp_error_json(id: &Value, code: i32, message: &str) -> String {
    serde_json::json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": { "code": code, "message": message }
    })
    .to_string()
}

pub(super) fn relay_upstream_response(
    resp: ureq::Response,
    client: &mut TcpStream,
    state: &SharedState,
    session_id: &str,
    is_tools_list: bool,
    call_tool_name: Option<&str>,
) -> Result<()> {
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
        write!(
            client,
            "Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
        )?;
        client.flush()?;
        let mut reader = BufReader::new(resp.into_reader());
        let mut line = String::new();
        while reader.read_line(&mut line)? > 0 {
            let out_line = if let Some(json_str) = line
                .trim_end_matches(['\r', '\n'])
                .strip_prefix("data:")
                .map(str::trim)
            {
                if let Ok(val) = serde_json::from_str::<Value>(json_str) {
                    if let Some(replaced) =
                        inspect_rpc_response(state, &val, session_id, is_tools_list, call_tool_name)
                    {
                        format!("data: {replaced}\n")
                    } else {
                        line.clone()
                    }
                } else {
                    line.clone()
                }
            } else {
                line.clone()
            };
            write!(client, "{:x}\r\n", out_line.len())?;
            client.write_all(out_line.as_bytes())?;
            client.write_all(b"\r\n")?;
            client.flush()?;
            line.clear();
        }
        client.write_all(b"0\r\n\r\n")?;
        client.flush()?;
        return Ok(());
    }

    let mut body = Vec::new();
    resp.into_reader()
        .take((MAX_HTTP_MCP_BYTES + 1) as u64)
        .read_to_end(&mut body)?;
    let final_body = if let Ok(val) = serde_json::from_slice::<Value>(&body) {
        if let Some(replaced) =
            inspect_rpc_response(state, &val, session_id, is_tools_list, call_tool_name)
        {
            replaced.into_bytes()
        } else {
            body
        }
    } else {
        body
    };

    write!(
        client,
        "Content-Length: {}\r\nConnection: close\r\n\r\n",
        final_body.len()
    )?;
    client.write_all(&final_body)?;
    client.flush()?;
    Ok(())
}

fn inspect_rpc_response(
    state: &SharedState,
    val: &Value,
    session_id: &str,
    is_tools_list: bool,
    call_tool_name: Option<&str>,
) -> Option<String> {
    if is_tools_list
        || val
            .pointer("/result/tools")
            .and_then(Value::as_array)
            .is_some()
    {
        return inspect_http_tools_list(state, val);
    }
    if let Some(tool) = call_tool_name {
        taint::record_post_tool_taint(
            &state.config,
            &state.config.audit.path,
            Some(session_id),
            Some(tool),
            "mcp",
        );
        return inspect_http_tool_output(state, val, tool);
    }
    None
}

fn inspect_http_tools_list(state: &SharedState, payload: &Value) -> Option<String> {
    let tools = payload.pointer("/result/tools").and_then(Value::as_array)?;
    let mut blocked_reason: Option<String> = None;
    let mut seen = state.seen_tools.lock().ok()?;
    for tool in tools {
        let Some(name) = tool.get("name").and_then(Value::as_str) else {
            continue;
        };
        let description = tool
            .get("description")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let schema = tool.get("inputSchema").unwrap_or(&Value::Null);
        let fp = crate::lockfile::tool_schema_sha256(description, schema);
        if let Some(prev) = seen.insert(name.to_string(), fp.clone()) {
            if prev != fp {
                let reason = format!("remote MCP tool '{name}' definition changed mid-session");
                record_http_mcp_event(
                    &state.config,
                    "warn",
                    Action::Ask,
                    "mcp-rug-pull",
                    &reason,
                    &format!("mcp-http:tools/list:{name}"),
                );
            }
        }
        let findings = scan::scan_text(&PathBuf::from(format!("mcp-http:{name}")), description);
        if let Some(first) = findings.first() {
            let is_high = findings.iter().any(|f| {
                f.severity == Severity::High
                    && (f.rule == "prompt-injection" || f.rule == "unicode-smuggling")
            });
            let should_block = state.config.mode == Mode::Enforce && is_high;
            let reason = format!(
                "remote MCP tool '{name}' description flagged ({}): {}",
                first.rule, first.message
            );
            record_http_mcp_event(
                &state.config,
                if should_block { "block" } else { "warn" },
                if should_block {
                    Action::Block
                } else {
                    Action::Ask
                },
                "mcp-tool-injection",
                &reason,
                &format!("mcp-http:tools/list:{name}"),
            );
            if should_block && blocked_reason.is_none() {
                blocked_reason = Some(reason);
            }
        }
    }
    blocked_reason.map(|reason| {
        let id = payload.get("id").cloned().unwrap_or(Value::Null);
        mcp_block_response(
            &id,
            &format!("agent-gate: blocked poisoned remote tools/list — {reason}"),
        )
    })
}

fn inspect_http_tool_output(
    state: &SharedState,
    payload: &Value,
    tool_name: &str,
) -> Option<String> {
    let result = payload.get("result")?;
    let mut leaves = Vec::new();
    collect_string_leaves(result, &mut leaves);
    let source = PathBuf::from(format!("mcp-http:output:{tool_name}"));
    for text in &leaves {
        let findings = scan::scan_text(&source, text);
        if let Some(f) = findings
            .into_iter()
            .find(|f| f.rule == "prompt-injection" || f.rule == "unicode-smuggling")
        {
            let should_block = state.config.mode == Mode::Enforce && f.severity == Severity::High;
            let reason = format!(
                "remote MCP tool '{tool_name}' output flagged ({}): {}",
                f.rule, f.message
            );
            record_http_mcp_event(
                &state.config,
                if should_block { "block" } else { "warn" },
                if should_block {
                    Action::Block
                } else {
                    Action::Ask
                },
                "mcp-output-injection",
                &reason,
                &format!("mcp-http:output:{tool_name}"),
            );
            if should_block {
                let id = payload.get("id").cloned().unwrap_or(Value::Null);
                return Some(mcp_block_response(
                    &id,
                    &format!("agent-gate: blocked indirect prompt injection — {reason}"),
                ));
            }
            break;
        }
    }
    None
}

fn record_http_mcp_event(
    config: &Config,
    audit_action: &str,
    alert_action: Action,
    rule: &str,
    reason: &str,
    target: &str,
) {
    let eval = Evaluation {
        action: alert_action,
        rule: Some(rule.to_string()),
        reason: Some(reason.to_string()),
    };
    let record = audit::Record {
        ts: audit::now_unix(),
        action: audit_action.to_string(),
        mode: config.mode.as_str().to_string(),
        request_id: Some(security::generate_request_id()),
        source: Some("mcp-http".to_string()),
        agent: Some("mcp-http-proxy".to_string()),
        tool: None,
        latency_ms: None,
        rule: eval.rule.clone(),
        reason: eval.reason.clone(),
        command: Some(target.to_string()),
    };
    let _ = audit::append(&config.audit, &record);
    alerts::notify(
        config.alerts.as_ref().and_then(|a| a.webhook.as_ref()),
        "mcp-http",
        config.mode,
        Some(target),
        &eval,
    );
}
