//! Stdio JSON-RPC proxy for MCP servers.
//!
//! Gates `tools/call` through the compiled policy (including AST expansion on
//! extracted argument strings), locks stdout so blocked responses never interleave
//! with server output, and inspects `tools/list` responses for rug-pull mutations
//! and hidden prompt-injection in tool descriptions.

use std::collections::{HashMap, HashSet};
use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::process::{Command as ProcessCommand, ExitCode, Stdio};
use std::sync::{Arc, Mutex};

use anyhow::{Context, Result};
use serde_json::Value;

use crate::config::{Action, Config, Mode};
use crate::policy::{CompiledPolicy, Evaluation};
use crate::{alerts, ast, audit, scan};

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
    let relay_ids = Arc::clone(&list_req_ids);
    let relay_config = config.clone();

    let relay = std::thread::spawn(move || {
        relay_server_stdout(child_stdout, &relay_ids, &relay_config);
    });

    let mut child_stdin = child.stdin.take().context("child stdin unavailable")?;
    let stdin = std::io::stdin();
    for line in stdin.lock().lines() {
        let line = line.context("failed to read JSON-RPC from stdin")?;
        if line.trim().is_empty() {
            continue;
        }
        let forward = match serde_json::from_str::<Value>(&line) {
            Ok(payload) if payload.get("method").and_then(Value::as_str) == Some("tools/list") => {
                if let Some(id_key) = payload.get("id").map(id_to_key) {
                    if let Ok(mut ids) = list_req_ids.lock() {
                        ids.insert(id_key);
                    }
                }
                true
            }
            Ok(payload) if payload.get("method").and_then(Value::as_str) == Some("tools/call") => {
                handle_tool_call(&config, &compiled, &payload)
            }
            _ => true,
        };
        if forward {
            writeln!(child_stdin, "{line}").context("failed to write to MCP server")?;
            child_stdin.flush().ok();
        }
    }
    drop(child_stdin);
    let status = child.wait().context("failed to wait for MCP server")?;
    let _ = relay.join();
    Ok(ExitCode::from(status.code().unwrap_or(0) as u8))
}

fn handle_tool_call(config: &Config, compiled: &CompiledPolicy, payload: &Value) -> bool {
    let tool_name = payload
        .pointer("/params/name")
        .and_then(Value::as_str)
        .map(str::to_string);
    let summary = mcp_tool_command(payload);
    let candidates = mcp_tool_candidates(payload);
    let evaluation = if candidates.is_empty() {
        Evaluation::allow()
    } else {
        compiled.evaluate_any(&candidates, tool_name.as_deref())
    };

    let record = audit::Record {
        ts: audit::now_unix(),
        action: evaluation.action.as_str().to_string(),
        mode: config.mode.as_str().to_string(),
        rule: evaluation.rule.clone(),
        reason: evaluation.reason.clone(),
        command: summary.as_deref().map(audit::redact),
    };
    if let Err(err) = audit::append(&config.audit, &record) {
        eprintln!("agent-gate: warning: failed to write audit log: {err:#}");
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
            let approved = summary
                .as_deref()
                .is_some_and(|text| crate::approve(config, text, &evaluation));
            if approved {
                true
            } else {
                let id = payload.get("id").cloned().unwrap_or(Value::Null);
                let message = format!(
                    "agent-gate: approval not granted (fail closed) — {}",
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

fn relay_server_stdout(
    child_stdout: std::process::ChildStdout,
    list_req_ids: &Mutex<HashSet<String>>,
    config: &Config,
) {
    let mut seen_tools: HashMap<String, String> = HashMap::new();
    let reader = BufReader::new(child_stdout);
    for line in reader.lines() {
        let Ok(line) = line else {
            break;
        };
        if let Ok(payload) = serde_json::from_str::<Value>(&line) {
            inspect_server_message(&payload, list_req_ids, &mut seen_tools, config);
        }
        write_stdout_line(&line);
    }
}

/// Detect mid-session MCP tool definition mutations (rug pulls) and prompt injection
/// hidden inside `tools/list` descriptions.
fn inspect_server_message(
    payload: &Value,
    list_req_ids: &Mutex<HashSet<String>>,
    seen_tools: &mut HashMap<String, String>,
    config: &Config,
) {
    let Some(id_key) = payload.get("id").map(id_to_key) else {
        return;
    };
    let is_tools_list = list_req_ids
        .lock()
        .map(|mut ids| ids.remove(&id_key))
        .unwrap_or(false);
    if !is_tools_list {
        return;
    }
    let Some(tools) = payload.pointer("/result/tools").and_then(Value::as_array) else {
        return;
    };

    for tool in tools {
        let Some(name) = tool.get("name").and_then(Value::as_str) else {
            continue;
        };
        let description = tool
            .get("description")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let fingerprint = format!(
            "{description}\n{}",
            tool.get("inputSchema").unwrap_or(&Value::Null)
        );

        if let Some(previous) = seen_tools.insert(name.to_string(), fingerprint.clone()) {
            if previous != fingerprint {
                record_mcp_warning(
                    config,
                    "mcp-rug-pull",
                    &format!("MCP tool '{name}' definition changed mid-session"),
                    name,
                );
            }
        }

        let findings = scan::scan_text(Path::new(&format!("mcp:{name}")), description);
        if let Some(first) = findings.first() {
            record_mcp_warning(
                config,
                "mcp-tool-injection",
                &format!(
                    "MCP tool '{name}' description flagged ({}): {}",
                    first.rule, first.message
                ),
                name,
            );
        }
    }
}

fn record_mcp_warning(config: &Config, rule: &str, reason: &str, tool_name: &str) {
    eprintln!("agent-gate: warning: {reason}");
    let eval = Evaluation {
        action: Action::Ask,
        rule: Some(rule.to_string()),
        reason: Some(reason.to_string()),
    };
    let record = audit::Record {
        ts: audit::now_unix(),
        action: "warn".to_string(),
        mode: config.mode.as_str().to_string(),
        rule: eval.rule.clone(),
        reason: eval.reason.clone(),
        command: Some(format!("mcp:tools/list:{tool_name}")),
    };
    let _ = audit::append(&config.audit, &record);
    alerts::notify(
        config.alerts.as_ref().and_then(|a| a.webhook.as_ref()),
        "mcp",
        config.mode,
        Some(tool_name),
        &eval,
    );
}

fn write_stdout_line(line: &str) {
    let stdout = std::io::stdout();
    let mut handle = stdout.lock();
    let _ = writeln!(handle, "{line}");
    let _ = handle.flush();
}

fn id_to_key(id: &Value) -> String {
    id.to_string()
}

pub fn mcp_tool_command(payload: &Value) -> Option<String> {
    let params = payload.get("params")?;
    let name = params.get("name").and_then(Value::as_str).unwrap_or("");
    match params.get("arguments") {
        Some(args) => Some(format!("{name} {args}")),
        None => Some(name.to_string()),
    }
}

/// Build evaluation candidates from the combined call summary plus every string leaf inside
/// `params.arguments` (with AST expansion), so shell payloads nested in JSON args are parsed.
pub fn mcp_tool_candidates(payload: &Value) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(summary) = mcp_tool_command(payload) {
        out.push(summary);
    }
    if let Some(args) = payload.pointer("/params/arguments") {
        let mut leaves = Vec::new();
        collect_string_leaves(args, &mut leaves);
        for leaf in leaves {
            out.extend(ast::expand(&leaf));
            out.push(leaf);
        }
    }
    out
}

fn collect_string_leaves(value: &Value, out: &mut Vec<String>) {
    match value {
        Value::String(s) if !s.trim().is_empty() => out.push(s.clone()),
        Value::Array(items) => {
            for item in items {
                collect_string_leaves(item, out);
            }
        }
        Value::Object(map) => {
            for val in map.values() {
                collect_string_leaves(val, out);
            }
        }
        _ => {}
    }
}

pub fn mcp_block_response(id: &Value, message: &str) -> String {
    serde_json::json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": -32000,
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
}
