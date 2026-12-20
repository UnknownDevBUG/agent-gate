mod approval;
mod ast;
mod audit;
mod config;
mod policy;
mod scan;
mod tui;

use std::io::{BufRead, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command as ProcessCommand, ExitCode, Stdio};

use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand};
use serde_json::Value;

use crate::config::{Action, Config, Format, Mode};

const DEFAULT_POLICY_FILE: &str = "agent-gate.yaml";

#[derive(Debug, Parser)]
#[command(
    name = "agent-gate",
    version,
    about = "Lightweight security gate for AI coding agents"
)]
struct Cli {
    /// Path to the policy file (default: AGENT_GATE_POLICY or ./agent-gate.yaml)
    #[arg(long, global = true, env = "AGENT_GATE_POLICY", value_name = "FILE")]
    policy: Option<PathBuf>,

    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Evaluate a hook payload from stdin against the policy
    Hook,
    /// Scan files for prompt injection and secret patterns
    Scan {
        /// File or directory to scan
        path: PathBuf,
        /// Print findings as JSON
        #[arg(long)]
        json: bool,
    },
    /// Show recent audit log entries
    Logs {
        /// Number of entries to show
        #[arg(long, default_value_t = 20)]
        limit: usize,
        /// Override audit log path
        #[arg(long, value_name = "FILE")]
        file: Option<PathBuf>,
    },
    /// Print the effective policy
    ShowConfig,
    /// Proxy an MCP server over stdio and gate tools/call through the policy
    McpProxy {
        /// Command to start the MCP server, e.g. `-- node server.js`
        #[arg(
            trailing_var_arg = true,
            required = true,
            allow_hyphen_values = true,
            value_name = "CMD"
        )]
        command: Vec<String>,
    },
    /// Run an agent with SHELL pointing at agent-gate (best-effort shell interception)
    Wrap {
        /// Agent command to run, e.g. `-- claude`
        #[arg(
            trailing_var_arg = true,
            required = true,
            allow_hyphen_values = true,
            value_name = "CMD"
        )]
        command: Vec<String>,
    },
    /// Shell shim invoked via wrapped SHELL (evaluates `-c` command then execs real shell)
    Shell {
        /// Arguments passed by the caller (e.g. `-c cmd`)
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Browse the audit log in a terminal UI
    Tui,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let is_hook = matches!(&cli.command, Command::Hook);
    match run(cli) {
        Ok(code) => code,
        Err(err) => {
            eprintln!("agent-gate: {err:#}");
            if is_hook {
                ExitCode::from(2)
            } else {
                ExitCode::from(1)
            }
        }
    }
}

fn run(cli: Cli) -> Result<ExitCode> {
    let policy_path = cli
        .policy
        .unwrap_or_else(|| PathBuf::from(DEFAULT_POLICY_FILE));
    match cli.command {
        Command::Hook => run_hook(&policy_path),
        Command::Scan { path, json } => run_scan(&path, json),
        Command::Logs { limit, file } => run_logs(&policy_path, limit, file),
        Command::ShowConfig => run_show_config(&policy_path),
        Command::McpProxy { command } => run_mcp_proxy(&policy_path, &command),
        Command::Wrap { command } => run_wrap(&policy_path, &command),
        Command::Shell { args } => run_shell(&policy_path, &args),
        Command::Tui => run_tui(&policy_path),
    }
}

fn load_config(path: &Path) -> Result<Config> {
    config::load(path)
}

/// Evaluate a command plus every sub-command the shell would run.
fn evaluate_command(rules: &[config::Rule], command: &str) -> Result<policy::Evaluation> {
    let mut candidates = vec![command.to_string()];
    candidates.extend(ast::expand(command));
    policy::evaluate_any(rules, &candidates)
}

/// Resolve an `ask` verdict through the configured approval channel.
fn approve(config: &Config, command: &str, evaluation: &policy::Evaluation) -> bool {
    let Some(approval_config) = config.approval.as_ref() else {
        return false;
    };
    let decision = approval::request(
        approval_config,
        &audit::redact(command),
        evaluation.rule.as_deref().unwrap_or("-"),
        evaluation.reason.as_deref().unwrap_or("-"),
    );
    if decision != approval::Decision::Approved {
        return false;
    }
    let record = audit::Record {
        ts: audit::now_unix(),
        action: "allow".to_string(),
        mode: config.mode.as_str().to_string(),
        rule: evaluation.rule.clone(),
        reason: Some("approved out-of-band".to_string()),
        command: Some(audit::redact(command)),
    };
    if let Err(err) = audit::append(&config.audit, &record) {
        eprintln!("agent-gate: warning: failed to write audit log: {err:#}");
    }
    true
}

fn run_hook(policy_path: &Path) -> Result<ExitCode> {
    let config = load_config(policy_path)?;

    let mut input = String::new();
    std::io::stdin()
        .read_to_string(&mut input)
        .context("failed to read hook payload from stdin")?;
    let payload: Value = serde_json::from_str(&input).context("hook payload is not valid JSON")?;

    let command = extract_command(&payload, &config.command_path);
    let evaluation = match command.as_deref() {
        Some(cmd) => evaluate_command(&config.rules, cmd)?,
        None => policy::Evaluation::allow(),
    };

    let record = audit::Record {
        ts: audit::now_unix(),
        action: evaluation.action.as_str().to_string(),
        mode: config.mode.as_str().to_string(),
        rule: evaluation.rule.clone(),
        reason: evaluation.reason.clone(),
        command: command.as_deref().map(audit::redact),
    };
    if let Err(err) = audit::append(&config.audit, &record) {
        eprintln!("agent-gate: warning: failed to write audit log: {err:#}");
    }

    if config.mode == Mode::Observe {
        return Ok(ExitCode::SUCCESS);
    }

    match evaluation.action {
        Action::Allow => Ok(ExitCode::SUCCESS),
        action if resolve_format(config.format, &payload) == Format::Claude => {
            let decision = match action {
                Action::Ask => "ask",
                _ => "deny",
            };
            let event = payload
                .get("hook_event_name")
                .and_then(Value::as_str)
                .filter(|name| !name.is_empty())
                .unwrap_or("PreToolUse");
            let reason = format_reason(action, &command, &evaluation);
            println!("{}", claude_output(event, decision, &reason));
            Ok(ExitCode::SUCCESS)
        }
        Action::Ask => {
            if approve(&config, command.as_deref().unwrap_or(""), &evaluation) {
                return Ok(ExitCode::SUCCESS);
            }
            eprintln!(
                "agent-gate: approval required for command: {}. Rule: {}. Reason: {}. \
                 No approval granted — blocking (fail closed).",
                command.as_deref().unwrap_or("<none>"),
                evaluation.rule.as_deref().unwrap_or("-"),
                evaluation.reason.as_deref().unwrap_or("-")
            );
            Ok(ExitCode::from(2))
        }
        Action::Block => {
            eprintln!(
                "agent-gate: blocked by rule {}: {}",
                evaluation.rule.as_deref().unwrap_or("-"),
                evaluation.reason.as_deref().unwrap_or("blocked by policy")
            );
            Ok(ExitCode::from(2))
        }
    }
}

fn resolve_format(format: Format, payload: &Value) -> Format {
    match format {
        Format::Auto => {
            if payload.get("hook_event_name").is_some() && payload.get("tool_name").is_some() {
                Format::Claude
            } else {
                Format::Generic
            }
        }
        other => other,
    }
}

fn format_reason(
    action: Action,
    command: &Option<String>,
    evaluation: &policy::Evaluation,
) -> String {
    let cmd = command
        .as_deref()
        .map(audit::redact)
        .unwrap_or_else(|| "<none>".to_string());
    let rule = evaluation.rule.as_deref().unwrap_or("-");
    let reason = evaluation.reason.as_deref().unwrap_or("blocked by policy");
    match action {
        Action::Ask => format!(
            "agent-gate: approval required for command: {cmd}. Rule: {rule}. Reason: {reason}"
        ),
        _ => format!("agent-gate: blocked by rule {rule}: {reason}"),
    }
}

fn claude_output(event: &str, decision: &str, reason: &str) -> String {
    serde_json::json!({
        "hookSpecificOutput": {
            "hookEventName": event,
            "permissionDecision": decision,
            "permissionDecisionReason": reason,
        }
    })
    .to_string()
}

fn extract_command(payload: &Value, path: &str) -> Option<String> {
    let mut current = payload;
    for part in path.split('.').filter(|part| !part.is_empty()) {
        match current {
            Value::Object(map) => current = map.get(part)?,
            Value::Array(items) => {
                let index: usize = part.parse().ok()?;
                current = items.get(index)?;
            }
            _ => return None,
        }
    }
    match current {
        Value::String(text) => Some(text.clone()),
        Value::Null => None,
        other => Some(other.to_string()),
    }
}

fn run_scan(path: &Path, json: bool) -> Result<ExitCode> {
    if !path.exists() {
        bail!("scan path does not exist: {}", path.display());
    }
    let findings = scan::scan_path(path)?;
    if json {
        println!("{}", serde_json::to_string_pretty(&findings)?);
    } else if findings.is_empty() {
        println!("agent-gate: no findings in {}", path.display());
    } else {
        for finding in &findings {
            println!(
                "{}:{}: [{}] {} — {}",
                finding.file.display(),
                finding.line,
                finding.severity,
                finding.rule,
                finding.message
            );
        }
        println!("agent-gate: {} finding(s)", findings.len());
    }
    if findings.is_empty() {
        Ok(ExitCode::SUCCESS)
    } else {
        Ok(ExitCode::from(1))
    }
}

fn run_logs(policy_path: &Path, limit: usize, file: Option<PathBuf>) -> Result<ExitCode> {
    let config = load_config(policy_path).unwrap_or_default();
    let path = match file {
        Some(path) => audit::resolve_path(&path),
        None => audit::resolve_path(&config.audit.path),
    };
    let lines = audit::tail(&path, limit)?;
    if lines.is_empty() {
        println!("agent-gate: no audit entries at {}", path.display());
        return Ok(ExitCode::SUCCESS);
    }
    for line in lines {
        match serde_json::from_str::<Value>(&line) {
            Ok(value) => {
                let ts = value.get("ts").and_then(Value::as_u64).unwrap_or(0);
                let action = value.get("action").and_then(Value::as_str).unwrap_or("?");
                let rule = value.get("rule").and_then(Value::as_str).unwrap_or("-");
                let command = value.get("command").and_then(Value::as_str).unwrap_or("-");
                println!("{ts} {action} [{rule}] {command}");
            }
            Err(_) => println!("{line}"),
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn shell_command_from_args(args: &[String]) -> Option<String> {
    for (index, arg) in args.iter().enumerate() {
        if arg.starts_with('-') && arg.contains('c') {
            return args.get(index + 1).cloned();
        }
    }
    None
}

fn shell_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

fn run_wrap(policy_path: &Path, command: &[String]) -> Result<ExitCode> {
    let exe = std::env::current_exe().context("cannot resolve agent-gate binary path")?;
    let wrapper = audit::resolve_path(Path::new("~/.local/share/agent-gate/shell-wrapper"));
    if let Some(parent) = wrapper.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let script = format!(
        "#!/bin/sh\nexec {} shell \"$@\"\n",
        shell_quote(&exe.to_string_lossy())
    );
    std::fs::write(&wrapper, script)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&wrapper, std::fs::Permissions::from_mode(0o755))?;
    }

    let real_shell = std::env::var("SHELL").unwrap_or_else(|_| "/bin/sh".to_string());
    let policy_abs = if policy_path.exists() {
        std::fs::canonicalize(policy_path).unwrap_or_else(|_| policy_path.to_path_buf())
    } else {
        policy_path.to_path_buf()
    };
    let status = ProcessCommand::new(&command[0])
        .args(&command[1..])
        .env("SHELL", &wrapper)
        .env("AGENT_GATE_REAL_SHELL", &real_shell)
        .env("AGENT_GATE_POLICY", &policy_abs)
        .status()
        .with_context(|| format!("cannot start agent command: {}", command[0]))?;
    Ok(ExitCode::from(status.code().unwrap_or(1) as u8))
}

fn run_shell(policy_path: &Path, args: &[String]) -> Result<ExitCode> {
    let config = match load_config(policy_path) {
        Ok(config) => config,
        Err(err) => {
            eprintln!("agent-gate: shell blocked (fail closed): {err:#}");
            return Ok(ExitCode::from(2));
        }
    };
    if let Some(command) = shell_command_from_args(args) {
        let evaluation = evaluate_command(&config.rules, &command)?;
        let record = audit::Record {
            ts: audit::now_unix(),
            action: evaluation.action.as_str().to_string(),
            mode: config.mode.as_str().to_string(),
            rule: evaluation.rule.clone(),
            reason: evaluation.reason.clone(),
            command: Some(audit::redact(&command)),
        };
        if let Err(err) = audit::append(&config.audit, &record) {
            eprintln!("agent-gate: warning: failed to write audit log: {err:#}");
        }
        if config.mode == Mode::Enforce {
            match evaluation.action {
                Action::Allow => {}
                Action::Ask | Action::Block => {
                    let approved =
                        evaluation.action == Action::Ask && approve(&config, &command, &evaluation);
                    if !approved {
                        eprintln!(
                            "agent-gate: shell blocked ({}) — {}",
                            evaluation.action.as_str(),
                            plain_reason(&evaluation)
                        );
                        return Ok(ExitCode::from(2));
                    }
                }
            }
        }
    }

    let real_shell =
        std::env::var("AGENT_GATE_REAL_SHELL").unwrap_or_else(|_| "/bin/sh".to_string());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        let err = ProcessCommand::new(&real_shell).args(args).exec();
        Err(anyhow::anyhow!("cannot exec {real_shell}: {err}"))
    }
    #[cfg(not(unix))]
    {
        let status = ProcessCommand::new(&real_shell)
            .args(args)
            .status()
            .with_context(|| format!("cannot run {real_shell}"))?;
        Ok(ExitCode::from(status.code().unwrap_or(1) as u8))
    }
}

fn run_tui(policy_path: &Path) -> Result<ExitCode> {
    let config = load_config(policy_path).unwrap_or_default();
    let path = audit::resolve_path(&config.audit.path);
    tui::run(&path)?;
    Ok(ExitCode::SUCCESS)
}

fn run_show_config(policy_path: &Path) -> Result<ExitCode> {
    let config = load_config(policy_path)?;
    println!("{config:#?}");
    Ok(ExitCode::SUCCESS)
}

fn mcp_tool_command(payload: &Value) -> Option<String> {
    let params = payload.get("params")?;
    let name = params.get("name").and_then(Value::as_str).unwrap_or("");
    match params.get("arguments") {
        Some(args) => Some(format!("{name} {args}")),
        None => Some(name.to_string()),
    }
}

fn mcp_block_response(id: &Value, message: &str) -> String {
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

fn plain_reason(evaluation: &policy::Evaluation) -> String {
    let rule = evaluation.rule.as_deref().unwrap_or("-");
    let reason = evaluation.reason.as_deref().unwrap_or("blocked by policy");
    format!("rule {rule}: {reason}")
}

fn run_mcp_proxy(policy_path: &Path, command: &[String]) -> Result<ExitCode> {
    let config = load_config(policy_path)?;
    let mut child = ProcessCommand::new(&command[0])
        .args(&command[1..])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .with_context(|| format!("cannot start MCP server: {}", command[0]))?;

    let child_stdout = child.stdout.take().context("child stdout unavailable")?;
    let relay = std::thread::spawn(move || {
        let mut reader = child_stdout;
        let _ = std::io::copy(&mut reader, &mut std::io::stdout());
    });

    let mut child_stdin = child.stdin.take().context("child stdin unavailable")?;
    let stdin = std::io::stdin();
    for line in stdin.lock().lines() {
        let line = line.context("failed to read JSON-RPC from stdin")?;
        if line.trim().is_empty() {
            continue;
        }
        let forward = match serde_json::from_str::<Value>(&line) {
            Ok(payload) if payload.get("method").and_then(Value::as_str) == Some("tools/call") => {
                let command_text = mcp_tool_command(&payload);
                let evaluation = match command_text.as_deref() {
                    Some(text) => evaluate_command(&config.rules, text)?,
                    None => policy::Evaluation::allow(),
                };
                let record = audit::Record {
                    ts: audit::now_unix(),
                    action: evaluation.action.as_str().to_string(),
                    mode: config.mode.as_str().to_string(),
                    rule: evaluation.rule.clone(),
                    reason: evaluation.reason.clone(),
                    command: command_text.as_deref().map(audit::redact),
                };
                if let Err(err) = audit::append(&config.audit, &record) {
                    eprintln!("agent-gate: warning: failed to write audit log: {err:#}");
                }
                match evaluation.action {
                    Action::Allow => true,
                    Action::Ask | Action::Block if config.mode == Mode::Observe => true,
                    Action::Ask => {
                        let approved = command_text
                            .as_deref()
                            .is_some_and(|text| approve(&config, text, &evaluation));
                        if approved {
                            true
                        } else {
                            let id = payload.get("id").cloned().unwrap_or(Value::Null);
                            let message = format!(
                                "agent-gate: approval not granted (fail closed) — {}",
                                plain_reason(&evaluation)
                            );
                            println!("{}", mcp_block_response(&id, &message));
                            false
                        }
                    }
                    Action::Block => {
                        let id = payload.get("id").cloned().unwrap_or(Value::Null);
                        let message =
                            format!("agent-gate: blocked by {}", plain_reason(&evaluation));
                        println!("{}", mcp_block_response(&id, &message));
                        false
                    }
                }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extract_command_reads_nested_path() {
        let payload: Value =
            serde_json::from_str(r#"{"tool_input":{"command":"rm -rf /"}}"#).unwrap();
        assert_eq!(
            extract_command(&payload, "tool_input.command").as_deref(),
            Some("rm -rf /")
        );
        assert_eq!(extract_command(&payload, "missing.path"), None);
    }

    #[test]
    fn claude_payload_autodetects_format() {
        let claude: Value = serde_json::from_str(
            r#"{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"ls"}}"#,
        )
        .unwrap();
        assert_eq!(resolve_format(Format::Auto, &claude), Format::Claude);
        let generic: Value = serde_json::from_str(r#"{"tool_input":{"command":"ls"}}"#).unwrap();
        assert_eq!(resolve_format(Format::Auto, &generic), Format::Generic);
    }

    #[test]
    fn shell_command_from_args_finds_c_flag() {
        let args = |list: &[&str]| list.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(
            shell_command_from_args(&args(&["-c", "ls -la"])).as_deref(),
            Some("ls -la")
        );
        assert_eq!(
            shell_command_from_args(&args(&["-lc", "echo hi"])).as_deref(),
            Some("echo hi")
        );
        assert_eq!(shell_command_from_args(&args(&["-i"])), None);
    }

    #[test]
    fn shell_quote_escapes_single_quotes() {
        assert_eq!(shell_quote("/a/b c"), "'/a/b c'");
        assert_eq!(shell_quote("it's"), "'it'\\''s'");
    }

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
    fn mcp_block_response_keeps_id_and_reason() {
        let out = mcp_block_response(&serde_json::json!(7), "blocked by test");
        let value: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(value["id"], 7);
        assert_eq!(value["error"]["message"], "blocked by test");
    }

    #[test]
    fn claude_output_has_permission_decision() {
        let out = claude_output("PreToolUse", "ask", "needs approval");
        let value: Value = serde_json::from_str(&out).unwrap();
        let inner = &value["hookSpecificOutput"];
        assert_eq!(inner["hookEventName"], "PreToolUse");
        assert_eq!(inner["permissionDecision"], "ask");
        assert_eq!(inner["permissionDecisionReason"], "needs approval");
    }
}
