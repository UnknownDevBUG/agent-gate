//! Server-to-client MCP stdio relay: tools/list rug-pull & lockfile drift checks and output injection scans.

use std::collections::{HashMap, HashSet};
use std::io::BufReader;
use std::path::PathBuf;
use std::sync::Mutex;

use serde_json::Value;

use crate::config::{Action, Config, Mode};
use crate::mcp_extract::collect_string_leaves;
use crate::scan;
use crate::scan::Severity;

use super::{
    id_to_key, mcp_block_response, read_bounded_line, record_mcp_event, write_stdout_line,
    BoundedLine, MAX_MCP_LINE_BYTES,
};

pub(super) struct RelayContext<'a> {
    pub list_req_ids: &'a Mutex<HashSet<String>>,
    pub call_req_ids: &'a Mutex<HashMap<String, String>>,
    pub config: &'a Config,
    pub server_cmd: &'a [String],
    pub session_id: &'a str,
}

pub(super) fn relay_server_stdout(child_stdout: std::process::ChildStdout, ctx: &RelayContext<'_>) {
    let mut seen_tools: HashMap<String, String> = HashMap::new();
    let mut reader = BufReader::new(child_stdout);
    loop {
        let line = match read_bounded_line(&mut reader, MAX_MCP_LINE_BYTES) {
            Ok(BoundedLine::Eof) | Err(_) => break,
            Ok(BoundedLine::TooLong) => {
                record_mcp_event(
                    ctx.config,
                    "block",
                    Action::Block,
                    "mcp-oversized-response",
                    &format!("MCP server response exceeded {MAX_MCP_LINE_BYTES} byte limit"),
                    "mcp:stdout",
                );
                write_stdout_line(&mcp_block_response(
                    &Value::Null,
                    "agent-gate: MCP server response exceeded size limit (fail closed)",
                ));
                continue;
            }
            Ok(BoundedLine::Line(l)) => l,
        };
        if let Ok(payload) = serde_json::from_str::<Value>(&line) {
            match payload {
                Value::Object(_) => {
                    if let Some(replacement) =
                        inspect_server_message(&payload, &mut seen_tools, ctx)
                    {
                        write_stdout_line(&replacement);
                        continue;
                    }
                }
                Value::Array(items) => {
                    let mut modified = false;
                    let mut out_items = Vec::with_capacity(items.len());
                    for item in items {
                        if let Some(replacement) =
                            inspect_server_message(&item, &mut seen_tools, ctx)
                        {
                            modified = true;
                            if let Ok(rep_val) = serde_json::from_str::<Value>(&replacement) {
                                out_items.push(rep_val);
                            }
                        } else {
                            out_items.push(item);
                        }
                    }
                    if modified {
                        if let Ok(serialized) = serde_json::to_string(&Value::Array(out_items)) {
                            write_stdout_line(&serialized);
                            continue;
                        }
                    }
                }
                _ => {}
            }
        }
        write_stdout_line(&line);
    }
}

/// Inspect server responses (`tools/list` rug pulls + lockfile drift + injection; `tools/call` output scan).
fn inspect_server_message(
    payload: &Value,
    seen_tools: &mut HashMap<String, String>,
    ctx: &RelayContext<'_>,
) -> Option<String> {
    let id_key = payload.get("id").map(id_to_key)?;

    if ctx
        .list_req_ids
        .lock()
        .map(|mut ids| ids.remove(&id_key))
        .unwrap_or(false)
    {
        return inspect_tools_list(payload, seen_tools, ctx.config, ctx.server_cmd);
    }

    if let Some(tool_name) = ctx
        .call_req_ids
        .lock()
        .ok()
        .and_then(|mut calls| calls.remove(&id_key))
    {
        crate::taint::record_post_tool_taint(
            ctx.config,
            &ctx.config.audit.path,
            Some(ctx.session_id),
            Some(&tool_name),
            "mcp",
        );
        return inspect_tool_output(payload, &tool_name, ctx.config);
    }
    None
}

pub(super) fn inspect_tools_list(
    payload: &Value,
    seen_tools: &mut HashMap<String, String>,
    config: &Config,
    server_cmd: &[String],
) -> Option<String> {
    let tools = payload.pointer("/result/tools").and_then(Value::as_array)?;
    let mut blocked_reason: Option<String> = None;
    if let Err(reason) = crate::lockfile::verify_runtime_tools_list(server_cmd, tools) {
        let should_block = config.mode == Mode::Enforce;
        record_mcp_event(
            config,
            if should_block { "block" } else { "warn" },
            if should_block {
                Action::Block
            } else {
                Action::Ask
            },
            "mcp-lockfile-drift",
            &reason,
            "mcp:tools/list:lockfile",
        );
        if should_block {
            blocked_reason = Some(reason);
        }
    }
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
                record_mcp_event(
                    config,
                    "warn",
                    Action::Ask,
                    "mcp-rug-pull",
                    &format!("MCP tool '{name}' definition changed mid-session"),
                    &format!("mcp:tools/list:{name}"),
                );
            }
        }
        let findings = scan::scan_text(&PathBuf::from(format!("mcp:{name}")), description);
        if let Some(first) = findings.first() {
            let is_high_injection = findings.iter().any(|f| {
                f.severity == Severity::High
                    && (f.rule == "prompt-injection" || f.rule == "unicode-smuggling")
            });
            let should_block = config.mode == Mode::Enforce && is_high_injection;
            let reason = format!(
                "MCP tool '{name}' description flagged ({}) - {}",
                first.rule, first.message
            );
            record_mcp_event(
                config,
                if should_block { "block" } else { "warn" },
                if should_block {
                    Action::Block
                } else {
                    Action::Ask
                },
                "mcp-tool-injection",
                &reason,
                &format!("mcp:tools/list:{name}"),
            );
            if should_block && blocked_reason.is_none() {
                blocked_reason = Some(reason);
            }
        }
    }
    if let Some(reason) = blocked_reason {
        let id = payload.get("id").cloned().unwrap_or(Value::Null);
        return Some(mcp_block_response(
            &id,
            &format!("agent-gate: blocked poisoned tools/list response: {reason}"),
        ));
    }
    None
}

pub(super) fn inspect_tool_output(
    payload: &Value,
    tool_name: &str,
    config: &Config,
) -> Option<String> {
    let result = payload.get("result")?;
    let mut leaves = Vec::new();
    collect_string_leaves(result, &mut leaves);
    let source = PathBuf::from(format!("mcp:output:{tool_name}"));

    for text in &leaves {
        let findings = scan::scan_text(&source, text);
        // Only treat prompt-injection and invisible Unicode smuggling as indirect injection.
        let injection = findings
            .into_iter()
            .find(|f| f.rule == "prompt-injection" || f.rule == "unicode-smuggling");
        if let Some(finding) = injection {
            let reason = format!(
                "MCP tool '{tool_name}' output flagged ({}) - {}",
                finding.rule, finding.message
            );
            let should_block = config.mode == Mode::Enforce && finding.severity == Severity::High;
            record_mcp_event(
                config,
                if should_block { "block" } else { "warn" },
                if should_block {
                    Action::Block
                } else {
                    Action::Ask
                },
                "mcp-output-injection",
                &reason,
                &format!("mcp:output:{tool_name}"),
            );
            if should_block {
                let id = payload.get("id").cloned().unwrap_or(Value::Null);
                return Some(mcp_block_response(
                    &id,
                    &format!("agent-gate: blocked indirect prompt injection in {reason}"),
                ));
            }
            break;
        }
    }
    None
}
