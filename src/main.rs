mod alerts;
mod approval;
mod ast;
mod audit;
mod config;
mod connectors;
mod mcp;
mod packs;
mod policy;
mod scan;
mod shell;
mod tui;

use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand};
use serde_json::Value;

use crate::config::{Action, Config, Format, Mode};
use crate::policy::{CompiledPolicy, Evaluation};

const DEFAULT_POLICY_FILE: &str = "agent-gate.yaml";

#[derive(Debug, Parser)]
#[command(
    name = "agent-gate",
    version,
    about = "Lightweight single-binary security gate for AI coding agents"
)]
struct Cli {
    /// Path to the policy file (default: AGENT_GATE_POLICY, ./agent-gate.yaml, or ~/.config/agent-gate.yaml)
    #[arg(long, global = true, env = "AGENT_GATE_POLICY", value_name = "FILE")]
    policy: Option<PathBuf>,

    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Auto-discover installed AI agents (Claude Code, Cursor, Gemini CLI) and attach hooks
    Setup {
        /// Initial mode: observe (log only) or enforce
        #[arg(long, default_value = "observe")]
        mode: String,
        /// Built-in policy pack: default, strict, or paranoid
        #[arg(long, default_value = "strict")]
        pack: String,
        /// Target agent(s): all, claude, cursor, or gemini
        #[arg(long, default_value = "all")]
        agent: String,
        /// Preview changes without modifying any files
        #[arg(long)]
        dry_run: bool,
    },
    /// Remove agent-gate hooks from AI agent configurations
    Unhook {
        /// Target agent(s): all, claude, cursor, or gemini
        #[arg(long, default_value = "all")]
        agent: String,
        /// Preview changes without modifying any files
        #[arg(long)]
        dry_run: bool,
    },
    /// Switch active policy mode (`observe` or `enforce`) in place
    Mode {
        /// New mode: observe or enforce
        mode: String,
    },
    /// Show policy, detected agent connectors, channels, and audit summary
    Status,
    /// Evaluate a hook payload from stdin against the policy
    Hook,
    /// Validate policy syntax, regexes, rule hygiene, permissions, and env vars
    Check,
    /// Dry-run a command against the policy (shows AST expansion if compiled with `ast`)
    Eval {
        /// Command text to evaluate
        command: String,
        /// Optional tool name to simulate (e.g. Bash, Write)
        #[arg(long)]
        tool: Option<String>,
    },
    /// Write a starter policy file from a built-in pack
    Init {
        /// Output path (default: ./agent-gate.yaml)
        #[arg(long, default_value = DEFAULT_POLICY_FILE, value_name = "FILE")]
        output: PathBuf,
        /// Initial mode: observe (log only) or enforce
        #[arg(long, default_value = "observe")]
        mode: String,
        /// Built-in policy pack: default, strict, or paranoid
        #[arg(long, default_value = "default")]
        pack: String,
        /// Overwrite existing file if present
        #[arg(long)]
        force: bool,
    },
    /// Scan files for prompt injection, invisible Unicode smuggling, and secrets
    Scan {
        /// File or directory to scan
        path: PathBuf,
        /// Print findings as JSON
        #[arg(long)]
        json: bool,
    },
    /// Auto-discover and scan all installed agent skills, hooks, and MCP configs
    ScanInstalled {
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
        /// Filter by action (allow, ask, block, warn)
        #[arg(long)]
        action: Option<String>,
        /// Print raw JSON lines
        #[arg(long)]
        json: bool,
    },
    /// Print the effective policy as YAML (or JSON with --json)
    ShowConfig {
        /// Print as JSON instead of YAML
        #[arg(long)]
        json: bool,
    },
    /// Proxy an MCP server over stdio, gate tools/call, and scan tools/list + outputs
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
    /// Browse the audit log in an interactive terminal UI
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

fn resolve_policy_path(explicit: Option<PathBuf>, prefer_global: bool) -> PathBuf {
    if let Some(path) = explicit {
        return audit::resolve_path(&path);
    }
    let local = PathBuf::from(DEFAULT_POLICY_FILE);
    if !prefer_global && local.exists() {
        return local;
    }
    let global = connectors::default_policy_path();
    if prefer_global || global.exists() {
        return global;
    }
    local
}

fn run(cli: Cli) -> Result<ExitCode> {
    let prefer_global = matches!(&cli.command, Command::Setup { .. });
    let policy_path = resolve_policy_path(cli.policy, prefer_global);
    match cli.command {
        Command::Setup {
            mode,
            pack,
            agent,
            dry_run,
        } => {
            connectors::run_setup(&policy_path, &mode, &pack, &agent, dry_run)?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Unhook { agent, dry_run } => {
            connectors::run_unhook(&agent, dry_run)?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Mode { mode } => {
            connectors::run_set_mode(&policy_path, &mode)?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Status => {
            connectors::run_status(&policy_path)?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Hook => run_hook(&policy_path),
        Command::Check => run_check(&policy_path),
        Command::Eval { command, tool } => run_eval(&policy_path, &command, tool.as_deref()),
        Command::Init {
            output,
            mode,
            pack,
            force,
        } => run_init(&output, &mode, &pack, force),
        Command::Scan { path, json } => run_scan(&path, json),
        Command::ScanInstalled { json } => run_scan_installed(json),
        Command::Logs {
            limit,
            file,
            action,
            json,
        } => run_logs(&policy_path, limit, file, action.as_deref(), json),
        Command::ShowConfig { json } => run_show_config(&policy_path, json),
        Command::McpProxy { command } => mcp::run(&policy_path, &command),
        Command::Wrap { command } => shell::run_wrap(&policy_path, &command),
        Command::Shell { args } => shell::run_shell(&policy_path, &args),
        Command::Tui => run_tui(&policy_path),
    }
}

pub(crate) fn load_config(path: &Path) -> Result<Config> {
    config::load(path)
}

/// Evaluate self-protection (if enabled) plus the command and every AST sub-command.
pub(crate) fn evaluate_command(
    config: &Config,
    compiled: &CompiledPolicy,
    policy_path: &Path,
    command: &str,
    tool_name: Option<&str>,
) -> Evaluation {
    let mut candidates = vec![command.to_string()];
    candidates.extend(ast::expand(command));
    if config.self_protect {
        let audit_path = audit::resolve_path(&config.audit.path);
        if let Some(ev) =
            policy::check_self_protect(&candidates, tool_name, policy_path, &audit_path)
        {
            return ev;
        }
    }
    compiled.evaluate_any(&candidates, tool_name)
}

/// Resolve an `ask` verdict through the configured approval channel.
pub(crate) fn approve(config: &Config, command: &str, evaluation: &Evaluation) -> bool {
    let Some(approval_config) = config.approval.as_ref() else {
        return false;
    };
    let redacted = audit::redact(command);
    let decision = approval::request(
        approval_config,
        &redacted,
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
        command: Some(redacted),
    };
    if let Err(err) = audit::append(&config.audit, &record) {
        eprintln!("agent-gate: warning: failed to write audit log: {err:#}");
    }
    true
}

pub(crate) fn plain_reason(evaluation: &Evaluation) -> String {
    let rule = evaluation.rule.as_deref().unwrap_or("-");
    let reason = evaluation.reason.as_deref().unwrap_or("blocked by policy");
    format!("rule {rule}: {reason}")
}

fn run_hook(policy_path: &Path) -> Result<ExitCode> {
    let config = load_config(policy_path)?;
    let compiled = CompiledPolicy::compile(&config.rules)?;

    let mut input = String::new();
    std::io::stdin()
        .read_to_string(&mut input)
        .context("failed to read hook payload from stdin")?;
    let payload: Value = serde_json::from_str(&input).context("hook payload is not valid JSON")?;

    let tool_name = payload
        .get("tool_name")
        .and_then(Value::as_str)
        .filter(|t| !t.is_empty());
    let command = extract_target(&payload, &config);
    let evaluation = match command.as_deref() {
        Some(cmd) => evaluate_command(&config, &compiled, policy_path, cmd, tool_name),
        None => Evaluation::allow(),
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
    alerts::notify(
        config.alerts.as_ref().and_then(|a| a.webhook.as_ref()),
        "hook",
        config.mode,
        command.as_deref(),
        &evaluation,
    );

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
            let safe_cmd = command
                .as_deref()
                .map(audit::redact)
                .unwrap_or_else(|| "<none>".to_string());
            eprintln!(
                "agent-gate: approval required for command: {safe_cmd}. Rule: {}. Reason: {}. \
                 No approval granted — blocking (fail closed).",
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

fn run_check(policy_path: &Path) -> Result<ExitCode> {
    let config = load_config(policy_path)?;
    let _compiled = CompiledPolicy::compile(&config.rules)?;
    let mut warnings = policy::lint_rules(&config.rules);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = std::fs::metadata(policy_path) {
            if meta.permissions().mode() & 0o002 != 0 {
                warnings.push(format!(
                    "policy file {} is world-writable (run chmod 600 or 644)",
                    policy_path.display()
                ));
            }
        }
    }

    if let Some(tg) = config.approval.as_ref().and_then(|a| a.telegram.as_ref()) {
        if tg.chat_id.trim().is_empty() {
            warnings.push("approval.telegram.chat_id is empty".to_string());
        }
        if std::env::var(&tg.token_env)
            .map(|v| v.trim().is_empty())
            .unwrap_or(true)
        {
            warnings.push(format!(
                "approval.telegram env var '{}' is not set (ask rules will fail closed)",
                tg.token_env
            ));
        }
    }
    if let Some(wh) = config.alerts.as_ref().and_then(|a| a.webhook.as_ref()) {
        if std::env::var(&wh.url_env)
            .map(|v| v.trim().is_empty())
            .unwrap_or(true)
        {
            warnings.push(format!(
                "alerts.webhook env var '{}' is not set (alerts will be skipped)",
                wh.url_env
            ));
        }
    }

    println!(
        "agent-gate: policy OK ({}, mode={}, self_protect={}, rules={}, ast={})",
        policy_path.display(),
        config.mode.as_str(),
        if config.self_protect { "on" } else { "off" },
        config.rules.len(),
        if cfg!(feature = "ast") { "on" } else { "off" }
    );
    for warning in &warnings {
        println!("  warning: {warning}");
    }
    Ok(ExitCode::SUCCESS)
}

fn run_eval(policy_path: &Path, command: &str, tool: Option<&str>) -> Result<ExitCode> {
    let config = load_config(policy_path)?;
    let compiled = CompiledPolicy::compile(&config.rules)?;
    let expanded = ast::expand(command);
    let evaluation = evaluate_command(&config, &compiled, policy_path, command, tool);

    println!("action: {}", evaluation.action.as_str());
    println!("rule:   {}", evaluation.rule.as_deref().unwrap_or("-"));
    println!("reason: {}", evaluation.reason.as_deref().unwrap_or("-"));
    println!("mode:   {}", config.mode.as_str());
    if !expanded.is_empty() {
        println!("ast_candidates:");
        for candidate in &expanded {
            println!("  - {}", audit::redact(candidate));
        }
    }
    match evaluation.action {
        Action::Allow => Ok(ExitCode::SUCCESS),
        Action::Ask | Action::Block => Ok(ExitCode::from(2)),
    }
}

fn run_init(output: &Path, mode: &str, pack: &str, force: bool) -> Result<ExitCode> {
    let content = packs::render(pack, mode)?;
    if output.exists() && !force {
        bail!(
            "{} already exists (pass --force to overwrite)",
            output.display()
        );
    }
    if let Some(parent) = output.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(output, content)
        .with_context(|| format!("cannot write {}", output.display()))?;
    println!(
        "wrote starter policy to {} (pack: {pack}, mode: {mode})",
        output.display()
    );
    println!("next: run `agent-gate --policy {} check`", output.display());
    Ok(ExitCode::SUCCESS)
}

fn extract_target(payload: &Value, config: &Config) -> Option<String> {
    if let Some(cmd) = extract_command(payload, &config.command_path) {
        return Some(cmd);
    }
    for path in &config.extra_paths {
        if let Some(val) = extract_command(payload, path) {
            return Some(val);
        }
    }
    None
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

fn format_reason(action: Action, command: &Option<String>, evaluation: &Evaluation) -> String {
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

fn print_findings(findings: &[scan::Finding], label: &str, json: bool) -> Result<ExitCode> {
    if json {
        println!("{}", serde_json::to_string_pretty(findings)?);
    } else if findings.is_empty() {
        println!("agent-gate: no findings in {label}");
    } else {
        for finding in findings {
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

fn run_scan(path: &Path, json: bool) -> Result<ExitCode> {
    if !path.exists() {
        bail!("scan path does not exist: {}", path.display());
    }
    let findings = scan::scan_path(path)?;
    print_findings(&findings, &path.display().to_string(), json)
}

fn run_scan_installed(json: bool) -> Result<ExitCode> {
    let home = audit::home_dir().context("cannot determine home directory")?;
    let cwd = std::env::current_dir().ok();
    let (targets, findings) = scan::scan_installed(&home, cwd.as_deref())?;
    if !json {
        println!(
            "agent-gate: scanned {} installed agent location(s)",
            targets.len()
        );
    }
    print_findings(&findings, "installed agent configs/skills", json)
}

fn run_logs(
    policy_path: &Path,
    limit: usize,
    file: Option<PathBuf>,
    action_filter: Option<&str>,
    json: bool,
) -> Result<ExitCode> {
    let config = load_config(policy_path).unwrap_or_default();
    let path = match file {
        Some(path) => audit::resolve_path(&path),
        None => audit::resolve_path(&config.audit.path),
    };
    let all_lines = audit::tail(&path, usize::MAX)?;
    let filtered: Vec<String> = all_lines
        .into_iter()
        .filter(|line| match action_filter {
            None => true,
            Some(want) => serde_json::from_str::<Value>(line)
                .ok()
                .and_then(|v| {
                    v.get("action")
                        .and_then(Value::as_str)
                        .map(|a| a.eq_ignore_ascii_case(want))
                })
                .unwrap_or(false),
        })
        .collect();
    let start = filtered.len().saturating_sub(limit);
    let lines = &filtered[start..];
    if lines.is_empty() {
        println!("agent-gate: no audit entries at {}", path.display());
        return Ok(ExitCode::SUCCESS);
    }
    for line in lines {
        if json {
            println!("{line}");
            continue;
        }
        match serde_json::from_str::<Value>(line) {
            Ok(value) => {
                let ts = value.get("ts").and_then(Value::as_u64).unwrap_or(0);
                let action = value.get("action").and_then(Value::as_str).unwrap_or("?");
                let rule = value.get("rule").and_then(Value::as_str).unwrap_or("-");
                let command = value.get("command").and_then(Value::as_str).unwrap_or("-");
                println!("{} {:<5} [{rule}] {command}", audit::format_ts(ts), action);
            }
            Err(_) => println!("{line}"),
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn run_tui(policy_path: &Path) -> Result<ExitCode> {
    let config = load_config(policy_path).unwrap_or_default();
    let path = audit::resolve_path(&config.audit.path);
    tui::run(&path)?;
    Ok(ExitCode::SUCCESS)
}

fn run_show_config(policy_path: &Path, json: bool) -> Result<ExitCode> {
    let config = load_config(policy_path)?;
    if json {
        println!("{}", serde_json::to_string_pretty(&config)?);
    } else {
        print!("{}", serde_yaml_ng::to_string(&config)?);
    }
    Ok(ExitCode::SUCCESS)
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
    fn extract_target_falls_back_to_extra_paths() {
        let config = Config {
            extra_paths: vec!["tool_input.file_path".to_string()],
            ..Default::default()
        };
        let payload: Value =
            serde_json::from_str(r#"{"tool_name":"Write","tool_input":{"file_path":".env"}}"#)
                .unwrap();
        assert_eq!(extract_target(&payload, &config).as_deref(), Some(".env"));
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
    fn claude_output_has_permission_decision() {
        let out = claude_output("PreToolUse", "ask", "needs approval");
        let value: Value = serde_json::from_str(&out).unwrap();
        let inner = &value["hookSpecificOutput"];
        assert_eq!(inner["hookEventName"], "PreToolUse");
        assert_eq!(inner["permissionDecision"], "ask");
        assert_eq!(inner["permissionDecisionReason"], "needs approval");
    }
}
