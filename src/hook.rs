//! Provider-agnostic `PreToolUse` and `PostToolUse` hook runner plus approval helper.

use std::io::Read;
use std::path::Path;
use std::process::ExitCode;

use anyhow::{bail, Context, Result};
use serde_json::Value;

use crate::config::{Action, Config, Format, Mode};
use crate::policy::{CompiledPolicy, Evaluation};
use crate::{alerts, approval, audit, config, policy, protocol, scan, security, taint};

struct HookEvalInput<'a> {
    agent: &'a str,
    session_id: Option<String>,
    tool_name: Option<&'a str>,
    targets: &'a [String],
    write_contents: &'a [String],
}

pub(crate) fn run_hook(policy_path: &Path) -> Result<ExitCode> {
    let started = std::time::Instant::now();
    let cfg = config::load(policy_path)?;
    let compiled = CompiledPolicy::compile(&cfg.rules)?;
    let payload = read_hook_stdin()?;

    let fmt = protocol::resolve_format(cfg.format, &payload);
    let agent = protocol::detect_agent(&payload, fmt);
    let tool_name = protocol::extract_tool_name(&payload);

    if protocol::is_post_tool_event(&payload) {
        return Ok(handle_post_tool_hook(
            &cfg,
            fmt,
            &agent,
            tool_name.as_deref(),
            &payload,
            started,
        ));
    }

    let targets = protocol::extract_targets(&payload, &cfg);
    let write_contents = if policy::is_write_tool_name(tool_name.as_deref()) {
        protocol::extract_write_contents(&payload)
    } else {
        Vec::new()
    };
    let primary_cmd = targets.first().map(String::as_str);
    let session_id = extract_session_id(&payload).map(str::to_string);
    let (req_id, mut evaluation) = evaluate_hook_request(
        &cfg,
        &compiled,
        policy_path,
        HookEvalInput {
            agent: &agent,
            session_id,
            tool_name: tool_name.as_deref(),
            targets: &targets,
            write_contents: &write_contents,
        },
    );
    let elapsed_ms = started.elapsed().as_millis() as u64;

    record_and_notify_hook(
        &cfg,
        &agent,
        tool_name.clone(),
        primary_cmd,
        &req_id,
        elapsed_ms,
        &mut evaluation,
    );

    if cfg.mode == Mode::Observe {
        emit_allow(fmt);
        return Ok(ExitCode::SUCCESS);
    }

    Ok(emit_hook_verdict(
        &cfg,
        fmt,
        &payload,
        primary_cmd,
        &req_id,
        &evaluation,
    ))
}

/// Resolve an `ask` verdict through the configured approval channel, bound by `request_id`.
pub(crate) fn approve(
    cfg: &Config,
    command: &str,
    evaluation: &Evaluation,
    request_id: Option<&str>,
) -> bool {
    let approval_config = cfg.approval.clone().unwrap_or_default();
    let redacted = audit::redact(command);
    let (decision, channel) = approval::request_with_channel(
        &approval_config,
        &redacted,
        evaluation.rule.as_deref().unwrap_or("-"),
        evaluation.reason.as_deref().unwrap_or("-"),
    );
    if decision != approval::Decision::Approved {
        return false;
    }
    let reason = match channel {
        "lease" => "approved by active local lease",
        "tui-approval" => "approved live in agent-gate tui",
        "tui-lease" => "approved live in agent-gate tui with temporary lease",
        "local-lease" => "approved locally with temporary lease",
        "local-dialog" => "approved via local desktop dialog",
        _ => "approved out-of-band",
    };
    let record = audit::Record {
        ts: audit::now_unix(),
        action: "allow".to_string(),
        mode: cfg.mode.as_str().to_string(),
        request_id: request_id.map(str::to_string),
        source: Some("approval".to_string()),
        agent: Some(channel.to_string()),
        tool: None,
        latency_ms: None,
        rule: evaluation.rule.clone(),
        reason: Some(reason.to_string()),
        command: Some(redacted),
    };
    if let Err(err) = audit::append(&cfg.audit, &record) {
        eprintln!("agent-gate: warning: failed to write audit log: {err:#}");
    }
    true
}

pub(crate) fn plain_reason(evaluation: &Evaluation) -> String {
    let rule = evaluation.rule.as_deref().unwrap_or("-");
    let reason = evaluation.reason.as_deref().unwrap_or("blocked by policy");
    format!("rule {rule}: {reason}")
}

fn read_hook_stdin() -> Result<Value> {
    const MAX_HOOK_STDIN_BYTES: usize = 4 * 1024 * 1024;
    let mut raw = Vec::new();
    std::io::stdin()
        .take((MAX_HOOK_STDIN_BYTES + 1) as u64)
        .read_to_end(&mut raw)
        .context("failed to read hook payload from stdin")?;
    if raw.len() > MAX_HOOK_STDIN_BYTES {
        bail!("hook payload exceeds {MAX_HOOK_STDIN_BYTES} byte limit (fail closed)");
    }
    let input = String::from_utf8(raw).context("hook payload is not valid UTF-8")?;
    serde_json::from_str(&input).context("hook payload is not valid JSON")
}

fn extract_session_id(payload: &Value) -> Option<&str> {
    payload
        .get("session_id")
        .or_else(|| payload.get("sessionId"))
        .or_else(|| payload.get("conversationId"))
        .and_then(Value::as_str)
}

fn evaluate_hook_request(
    cfg: &Config,
    compiled: &CompiledPolicy,
    policy_path: &Path,
    input: HookEvalInput<'_>,
) -> (String, Evaluation) {
    let mut req = security::SecurityRequest::new("hook", input.agent);
    if input.session_id.is_some() {
        req.session_id = input.session_id;
    }
    req.tool = input.tool_name.map(str::to_string);
    req.command = input.targets.first().cloned();
    req.targets = input.targets.to_vec();
    if policy::is_write_tool_name(input.tool_name) {
        req.paths = input.targets.to_vec();
        req.write_contents = input.write_contents.to_vec();
    }
    let ev = security::evaluate(cfg, compiled, policy_path, &req);
    (req.request_id, ev)
}

fn record_and_notify_hook(
    cfg: &Config,
    agent: &str,
    tool_name: Option<String>,
    primary_cmd: Option<&str>,
    req_id: &str,
    elapsed_ms: u64,
    evaluation: &mut Evaluation,
) {
    let record = audit::Record {
        ts: audit::now_unix(),
        action: evaluation.action.as_str().to_string(),
        mode: cfg.mode.as_str().to_string(),
        request_id: Some(req_id.to_string()),
        source: Some("hook".to_string()),
        agent: Some(agent.to_string()),
        tool: tool_name,
        latency_ms: Some(elapsed_ms),
        rule: evaluation.rule.clone(),
        reason: evaluation.reason.clone(),
        command: primary_cmd.map(audit::redact),
    };
    if let Err(err) = audit::append(&cfg.audit, &record) {
        eprintln!("agent-gate: warning: failed to write audit log: {err:#}");
        if cfg.audit.fail_closed && evaluation.action != Action::Block {
            *evaluation = Evaluation {
                action: Action::Block,
                rule: Some("audit-fail-closed".to_string()),
                reason: Some(format!("audit log unavailable (fail closed) - {err}")),
            };
        }
    }
    alerts::notify(
        cfg.alerts.as_ref().and_then(|a| a.webhook.as_ref()),
        "hook",
        cfg.mode,
        primary_cmd,
        evaluation,
    );
}

fn emit_hook_verdict(
    cfg: &Config,
    fmt: Format,
    payload: &Value,
    primary_cmd: Option<&str>,
    req_id: &str,
    evaluation: &Evaluation,
) -> ExitCode {
    match evaluation.action {
        Action::Allow => {
            emit_allow(fmt);
            ExitCode::SUCCESS
        }
        action if fmt == Format::Claude => {
            let decision = if action == Action::Ask { "ask" } else { "deny" };
            let event = payload
                .get("hook_event_name")
                .and_then(Value::as_str)
                .filter(|name| !name.is_empty())
                .unwrap_or("PreToolUse");
            let reason = protocol::format_reason(action, primary_cmd, evaluation);
            println!("{}", protocol::claude_output(event, decision, &reason));
            ExitCode::SUCCESS
        }
        action if fmt == Format::Cursor => {
            let perm = if action == Action::Ask { "ask" } else { "deny" };
            let reason = protocol::format_reason(action, primary_cmd, evaluation);
            println!("{}", protocol::cursor_output(perm, &reason));
            ExitCode::SUCCESS
        }
        action if fmt == Format::Gemini => {
            if action == Action::Ask
                && approve(cfg, primary_cmd.unwrap_or(""), evaluation, Some(req_id))
            {
                println!(r#"{{"decision":"allow"}}"#);
                return ExitCode::SUCCESS;
            }
            let reason = protocol::format_reason(action, primary_cmd, evaluation);
            println!("{}", protocol::gemini_output("deny", &reason));
            ExitCode::SUCCESS
        }
        action if fmt == Format::Antigravity => {
            let decision = if action == Action::Ask { "ask" } else { "deny" };
            let reason = protocol::format_reason(action, primary_cmd, evaluation);
            println!("{}", protocol::antigravity_output(decision, &reason));
            ExitCode::SUCCESS
        }
        Action::Ask => {
            if approve(cfg, primary_cmd.unwrap_or(""), evaluation, Some(req_id)) {
                return ExitCode::SUCCESS;
            }
            let safe_cmd = primary_cmd
                .map(audit::redact)
                .unwrap_or_else(|| "<none>".to_string());
            eprintln!(
                "agent-gate: approval required for command: {safe_cmd}. Rule: {}. Reason: {}. \
                 No approval granted: blocking (fail closed).",
                evaluation.rule.as_deref().unwrap_or("-"),
                evaluation.reason.as_deref().unwrap_or("-")
            );
            ExitCode::from(2)
        }
        Action::Block => {
            eprintln!(
                "agent-gate: blocked by rule {}: {}",
                evaluation.rule.as_deref().unwrap_or("-"),
                evaluation.reason.as_deref().unwrap_or("blocked by policy")
            );
            ExitCode::from(2)
        }
    }
}

fn emit_allow(fmt: Format) {
    match fmt {
        Format::Cursor => println!(r#"{{"permission":"allow"}}"#),
        Format::Gemini | Format::Antigravity => println!(r#"{{"decision":"allow"}}"#),
        Format::Claude | Format::Generic | Format::Auto => {}
    }
}

fn emit_post_allow(fmt: Format) {
    match fmt {
        // Antigravity PostToolUse protojson schema only accepts `overwriteResult` (empty `{}` = pass).
        Format::Antigravity => println!("{{}}"),
        other => emit_allow(other),
    }
}

/// Scan `PostToolUse` / `AfterTool` tool outputs for indirect prompt injection or Unicode smuggling.
fn handle_post_tool_hook(
    cfg: &Config,
    fmt: Format,
    agent: &str,
    tool_name: Option<&str>,
    payload: &Value,
    started: std::time::Instant,
) -> ExitCode {
    let outputs = protocol::extract_output_texts(payload);
    taint::record_post_tool_taint(
        cfg,
        &cfg.audit.path,
        extract_session_id(payload),
        tool_name,
        "post-hook",
    );
    let source_path = Path::new("post-tool-output");
    let hit = outputs.iter().find_map(|text| {
        scan::scan_text(source_path, text)
            .into_iter()
            .find(|f| {
                f.severity == scan::Severity::High
                    && (f.rule == "prompt-injection" || f.rule == "unicode-smuggling")
            })
            .map(|f| (f.rule, f.message))
    });

    let elapsed_ms = started.elapsed().as_millis() as u64;
    let Some((rule_id, msg)) = hit else {
        emit_post_allow(fmt);
        return ExitCode::SUCCESS;
    };

    let reason = format!(
        "indirect prompt injection detected in {} output ({rule_id}: {msg})",
        tool_name.unwrap_or("tool")
    );
    let eval = Evaluation {
        action: Action::Block,
        rule: Some("post-tool-injection".to_string()),
        reason: Some(reason.clone()),
    };
    let record = audit::Record {
        ts: audit::now_unix(),
        action: "block".to_string(),
        mode: cfg.mode.as_str().to_string(),
        request_id: Some(security::generate_request_id()),
        source: Some("post-hook".to_string()),
        agent: Some(agent.to_string()),
        tool: tool_name.map(str::to_string),
        latency_ms: Some(elapsed_ms),
        rule: eval.rule.clone(),
        reason: eval.reason.clone(),
        command: Some(format!("post-tool:{}", tool_name.unwrap_or("output"))),
    };
    if let Err(err) = audit::append(&cfg.audit, &record) {
        eprintln!("agent-gate: warning: failed to write audit log: {err:#}");
    }
    alerts::notify(
        cfg.alerts.as_ref().and_then(|a| a.webhook.as_ref()),
        "post-hook",
        cfg.mode,
        tool_name,
        &eval,
    );

    if cfg.mode == Mode::Observe {
        emit_post_allow(fmt);
        return ExitCode::SUCCESS;
    }

    let full_reason = format!("agent-gate: blocked by rule post-tool-injection: {reason}");
    match fmt {
        Format::Claude => {
            println!("{}", protocol::claude_post_tool_output(&full_reason));
            ExitCode::SUCCESS
        }
        Format::Cursor => {
            println!("{}", protocol::cursor_output("deny", &full_reason));
            ExitCode::SUCCESS
        }
        Format::Gemini => {
            println!("{}", protocol::gemini_output("deny", &full_reason));
            ExitCode::SUCCESS
        }
        Format::Antigravity => {
            println!("{}", protocol::antigravity_post_tool_output(&full_reason));
            ExitCode::SUCCESS
        }
        Format::Generic | Format::Auto => {
            eprintln!("{full_reason}");
            ExitCode::from(2)
        }
    }
}
