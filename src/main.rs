mod alerts;
mod approval;
mod approval_local;
mod approval_queue;
mod ast;
mod audit;
mod broker;
mod catalog;
mod cli_ops;
mod config;
mod config_allow;
mod connector_hooks;
mod connectors;
mod doctor;
mod egress;
mod http_wire;
mod impact;
mod lock;
mod lockfile;
mod mcp;
mod mcp_extract;
mod mcp_http;
mod mcp_wrap;
mod packs;
mod policy;
mod proctree;
mod protocol;
mod proxy;
mod report;
mod report_html;
mod sandbox;
mod scan;
mod security;
mod shell;
mod shield;
mod taint;
mod traffic;
mod tui;
mod tui_report;
mod tui_views;
mod undo;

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
    about = "Universal single-binary security gate for AI coding agents"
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
    /// Auto-discover installed AI agents (Claude, Cursor, Gemini, Antigravity, Codex, Windsurf + custom) and attach hooks
    Setup {
        /// Initial mode: observe (log only) or enforce (defaults to enforce when --all is set)
        #[arg(long)]
        mode: Option<String>,
        /// Built-in policy pack: default, strict, or paranoid
        #[arg(long, default_value = "strict")]
        pack: String,
        /// Target agent(s) - all, claude, cursor, gemini, antigravity, codex, windsurf, or custom connector name
        #[arg(long, default_value = "all")]
        agent: String,
        /// Also auto-discover and wrap all stdio MCP servers across installed clients
        #[arg(long)]
        mcp: bool,
        /// One-command full protection: enforce policy + hooks + MCP wrap + PATH shield + OS lock
        #[arg(long)]
        all: bool,
        /// Preview changes without modifying any files
        #[arg(long)]
        dry_run: bool,
    },
    /// Remove agent-gate hooks from AI agent configurations
    Unhook {
        /// Target agent(s) - all, claude, cursor, gemini, windsurf, or custom connector name
        #[arg(long, default_value = "all")]
        agent: String,
        /// Preview changes without modifying any files
        #[arg(long)]
        dry_run: bool,
    },
    /// Discover JSON, Zed JSONC, and Codex TOML configs and wrap stdio servers with mcp-proxy
    McpWrap {
        /// Optional specific MCP config file instead of auto-discovering all clients
        #[arg(long, value_name = "FILE")]
        file: Option<PathBuf>,
        /// Unwrap previously wrapped MCP servers back to their original commands
        #[arg(long)]
        undo: bool,
        /// Preview changes without modifying any files
        #[arg(long)]
        dry_run: bool,
    },
    /// Print a shell snippet (`eval "$(agent-gate env)"`) to guard any CLI agent via `ag <cmd>`
    Env,
    /// Switch active policy mode (`observe` or `enforce`) in place
    Mode {
        /// New mode: observe or enforce
        mode: String,
    },
    /// Insert a narrow `allow` rule at the top of agent-gate.yaml (first-match override, lock-safe)
    Allow {
        /// Optional tool name scope (e.g. Bash, Write, Read)
        #[arg(long)]
        tool: Option<String>,
        /// Regex pattern to allow (mutually exclusive with --command)
        #[arg(long, conflicts_with = "command")]
        pattern: Option<String>,
        /// Exact literal command string to allow (auto-escaped into ^...$)
        #[arg(long, conflicts_with = "pattern")]
        command: Option<String>,
        /// Optional rule name (auto-generated if omitted)
        #[arg(long)]
        name: Option<String>,
        /// Optional reason recorded in the YAML rule
        #[arg(long)]
        reason: Option<String>,
    },
    /// Show policy, detected connectors, discovered MCP configs, channels, and audit summary
    Status,
    /// Run a machine-wide guardrail health audit (and optional Agent Bill of Materials with --bom)
    Doctor {
        /// Automatically repair outdated/missing hooks and wrap unwrapped stdio MCP servers (respects OS locks)
        #[arg(long)]
        fix: bool,
        /// Include an Agent Bill of Materials (AIBOM) inventory of agents, hooks, and MCP configs
        #[arg(long)]
        bom: bool,
        /// Print machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Export formal security & token reports as text, JSON, CSV, Markdown, HTML, SARIF, or PDF
    Report {
        /// Output format: text, json, csv, md, html, or sarif
        #[arg(long, default_value = "text")]
        format: String,
        /// Time window: 1h, 24h, 7d, 30d, or all
        #[arg(long, default_value = "24h")]
        window: String,
        /// Optional output file path instead of stdout
        #[arg(short = 'o', long, value_name = "FILE")]
        output: Option<PathBuf>,
        /// Optional PDF export path using an already-installed system Chromium/Chrome/Edge browser
        #[arg(long, value_name = "FILE")]
        pdf: Option<PathBuf>,
    },
    /// Verify the SHA-256 tamper-evident hash chain of audit.jsonl
    AuditVerify {
        /// Override audit log path
        #[arg(long, value_name = "FILE")]
        file: Option<PathBuf>,
    },
    /// Evaluate a hook payload from stdin against the policy (provider-agnostic)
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
    /// Scan a repository before opening an AI agent for pre-trust hooks, rogue MCP, and traps
    ScanRepo {
        /// Repository directory to inspect (default: current directory)
        #[arg(default_value = ".")]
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
    /// Proxy a remote HTTP / Streamable-HTTP / SSE MCP endpoint on loopback (`127.0.0.1`)
    McpHttpProxy {
        /// Upstream remote MCP endpoint URL (e.g. https://mcp.example.com/mcp)
        #[arg(long, value_name = "URL")]
        upstream: String,
        /// Loopback host to bind (must be 127.0.0.1, localhost, or ::1)
        #[arg(long, default_value = "127.0.0.1")]
        host: String,
        /// Local port to listen on
        #[arg(long, default_value_t = 4319)]
        port: u16,
    },
    /// Run any AI agent with SHELL pointing at agent-gate (alias: `run`)
    #[command(visible_alias = "run")]
    Wrap {
        /// Start an ephemeral loopback proxy (127.0.0.1:0) with DLP & token tracking for this run
        #[arg(long)]
        proxy: bool,
        /// Strip live API keys from child env and inject them only in proxy for bound hosts (implies --proxy)
        #[arg(long)]
        broker: bool,
        /// Optional default upstream base URL for --proxy/--broker (e.g. https://api.deepseek.com)
        #[arg(long)]
        upstream: Option<String>,
        /// Agent command to run, e.g. `-- claude` or `-- aider`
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
    /// Manage supply-chain lockfile (`agent-gate.lock`) pinning MCP schemas and skills (`update` or `verify`)
    Lockfile {
        /// Action: update or verify
        action: String,
        /// Path to the lockfile (default: ./agent-gate.lock)
        #[arg(long, default_value = lockfile::DEFAULT_LOCKFILE, value_name = "FILE")]
        file: PathBuf,
        /// Also include global home-directory MCP configs and installed skills
        #[arg(long)]
        global: bool,
        /// Probe stdio MCP servers with tools/list during `update` to pin runtime tool schemas
        #[arg(long)]
        probe: bool,
    },
    /// Lock agent-gate.yaml (and optionally hook configs with --all) at the OS level
    Lock {
        /// Also lock detected agent hook configuration files
        #[arg(long)]
        all: bool,
    },
    /// Unlock OS-locked agent-gate.yaml (and optionally hook configs with --all)
    Unlock {
        /// Also unlock detected agent hook configuration files
        #[arg(long)]
        all: bool,
    },
    /// Run opt-in local reverse proxy (127.0.0.1) to log outbound API calls and token counts
    Proxy {
        /// Loopback host to bind (must be 127.0.0.1, localhost, or ::1)
        #[arg(long, default_value = "127.0.0.1")]
        host: String,
        /// Local port to listen on
        #[arg(long, default_value_t = 4318)]
        port: u16,
        /// Optional default upstream base URL (e.g. https://api.deepseek.com or http://127.0.0.1:1234)
        #[arg(long)]
        upstream: Option<String>,
        /// Optional default agent label when caller omits x-agent-gate-agent
        #[arg(long)]
        agent: Option<String>,
    },
    /// Run an AI agent inside an OS-level sandbox (macOS sandbox-exec / Linux bwrap / Windows AppContainer)
    Sandbox {
        /// Cut outbound network access (allows localhost only on macOS, unshared net on Linux)
        #[arg(long, conflicts_with = "allow_host")]
        no_net: bool,
        /// Allow outbound HTTP/HTTPS only to specified domains via ephemeral egress proxy (repeatable, macOS)
        #[arg(long = "allow-host", value_name = "DOMAIN", conflicts_with = "no_net")]
        allow_host: Vec<String>,
        /// Additional writable directory inside the sandbox (repeatable; policy/hooks stay read-only)
        #[arg(long = "allow-write", value_name = "DIR")]
        allow_write: Vec<PathBuf>,
        /// Print the generated sandbox profile/command without executing
        #[arg(long)]
        dry_run: bool,
        /// Agent command to execute inside the sandbox, e.g. `-- claude` or `-- python3 ...`
        #[arg(
            trailing_var_arg = true,
            required = true,
            allow_hyphen_values = true,
            value_name = "CMD"
        )]
        command: Vec<String>,
    },
    /// Enable, disable, or inspect vendor-agnostic Universal PATH Shield (`enable`, `disable`, `status`)
    Shield {
        /// Action: enable, disable, or status
        action: String,
        /// Optional comma-separated command list to shim (default: rm,git,curl,wget,ssh,scp,nc,chmod,chown,sudo,sh,bash,zsh,python,python3,node[,osascript])
        #[arg(long)]
        cmds: Option<String>,
    },
    /// Inspect or switch the 4-tier Autonomy Dial (`l0` read-only, `l1` supervised, `l2` guarded, `l3` autonomous)
    Autonomy {
        /// Target level (`l0`, `l1`, `l2`, `l3`, or `status`)
        level: Option<String>,
    },
    /// Save, list, or restore workspace file snapshots (`save`, `list`, `restore`)
    Undo {
        /// Action: save, list, or restore
        action: String,
        /// Target workspace directory (defaults to current directory)
        #[arg(long, value_name = "DIR")]
        dir: Option<PathBuf>,
        /// Snapshot ID to restore (defaults to latest)
        #[arg(long, value_name = "ID")]
        id: Option<String>,
        /// Optional label for `undo save`
        #[arg(long, value_name = "TEXT")]
        label: Option<String>,
        /// Preview restore changes without writing files
        #[arg(long)]
        dry_run: bool,
    },
    /// Open the interactive Live Monitor TUI (Guard, Tokens & Traffic, Settings, Report)
    Tui {
        /// Initial tab: guard, tokens, settings, or report
        #[arg(long, default_value = "guard")]
        tab: String,
    },
}

fn main() -> ExitCode {
    cli_ops::reset_sigpipe();
    if let Some(shim_cmd) = shield::invoked_shim_name() {
        return shield::dispatch(&shim_cmd);
    }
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
    let prefer_global = matches!(
        &cli.command,
        Command::Setup { .. } | Command::McpWrap { .. } | Command::Env
    );
    let policy_path = resolve_policy_path(cli.policy, prefer_global);
    match cli.command {
        Command::Setup {
            mode,
            pack,
            agent,
            mcp,
            all,
            dry_run,
        } => {
            let effective_mode = mode.unwrap_or_else(|| {
                if all {
                    "enforce".to_string()
                } else {
                    "observe".to_string()
                }
            });
            connectors::run_setup(
                &policy_path,
                &effective_mode,
                &pack,
                &agent,
                mcp,
                all,
                dry_run,
            )?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Unhook { agent, dry_run } => {
            connectors::run_unhook(&policy_path, &agent, dry_run)?;
            Ok(ExitCode::SUCCESS)
        }
        Command::McpWrap {
            file,
            undo,
            dry_run,
        } => {
            mcp_wrap::run(&policy_path, file.as_deref(), undo, dry_run)?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Env => {
            connectors::run_env(&policy_path);
            Ok(ExitCode::SUCCESS)
        }
        Command::Mode { mode } => {
            connectors::run_set_mode(&policy_path, &mode)?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Allow {
            tool,
            pattern,
            command,
            name,
            reason,
        } => {
            let pat = match (pattern, command) {
                (Some(p), None) => p,
                (None, Some(c)) => config::exact_command_pattern(&c),
                _ => anyhow::bail!("provide either --pattern <REGEX> or --command <CMD>"),
            };
            let rule_name = config::prepend_allow_rule(
                &policy_path,
                &config::AllowRuleSpec {
                    name,
                    tool,
                    pattern: pat,
                    reason,
                },
            )?;
            println!(
                "agent-gate: added top-priority allow rule '{rule_name}' to {}",
                policy_path.display()
            );
            Ok(ExitCode::SUCCESS)
        }
        Command::Status => {
            connectors::run_status(&policy_path)?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Doctor { fix, bom, json } => doctor::run(&policy_path, fix, bom, json),
        Command::Report {
            format,
            window,
            output,
            pdf,
        } => {
            report::run(
                &policy_path,
                &report::ReportOptions {
                    format: &format,
                    window: &window,
                    output: output.as_deref(),
                    pdf: pdf.as_deref(),
                },
            )?;
            Ok(ExitCode::SUCCESS)
        }
        Command::AuditVerify { file } => cli_ops::run_audit_verify(&policy_path, file),
        Command::Hook => run_hook(&policy_path),
        Command::Check => run_check(&policy_path),
        Command::Eval { command, tool } => run_eval(&policy_path, &command, tool.as_deref()),
        Command::Init {
            output,
            mode,
            pack,
            force,
        } => run_init(&output, &mode, &pack, force),
        Command::Scan { path, json } => cli_ops::run_scan(&path, json),
        Command::ScanInstalled { json } => cli_ops::run_scan_installed(json),
        Command::ScanRepo { path, json } => cli_ops::run_scan_repo(&path, json),
        Command::Logs {
            limit,
            file,
            action,
            json,
        } => cli_ops::run_logs(&policy_path, limit, file, action.as_deref(), json),
        Command::ShowConfig { json } => cli_ops::run_show_config(&policy_path, json),
        Command::McpProxy { command } => mcp::run(&policy_path, &command),
        Command::McpHttpProxy {
            upstream,
            host,
            port,
        } => {
            mcp_http::run(
                &policy_path,
                &mcp_http::McpHttpOptions {
                    host,
                    port,
                    upstream,
                },
            )?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Wrap {
            proxy,
            broker,
            upstream,
            command,
        } => {
            if upstream.is_some() && !proxy && !broker {
                bail!("--upstream requires --proxy or --broker");
            }
            shell::run_wrap(
                &policy_path,
                &command,
                shell::WrapOptions {
                    enable_proxy: proxy,
                    enable_broker: broker,
                    proxy_upstream: upstream,
                },
            )
        }
        Command::Shell { args } => shell::run_shell(&policy_path, &args),
        Command::Lockfile {
            action,
            file,
            global,
            probe,
        } => lockfile::run(&lockfile::LockfileOptions {
            action,
            file,
            global,
            probe,
        }),
        Command::Lock { all } => {
            let cfg = load_config(&policy_path).ok();
            lock::run_lock(&policy_path, cfg.as_ref(), all)?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Unlock { all } => {
            let cfg = load_config(&policy_path).ok();
            lock::run_unlock(&policy_path, cfg.as_ref(), all)?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Proxy {
            host,
            port,
            upstream,
            agent,
        } => cli_ops::run_proxy_cmd(&policy_path, host, port, upstream, agent),
        Command::Sandbox {
            no_net,
            allow_host,
            allow_write,
            dry_run,
            command,
        } => cli_ops::run_sandbox_cmd(
            &policy_path,
            no_net,
            allow_host,
            allow_write,
            dry_run,
            &command,
        ),
        Command::Shield { action, cmds } => shield::run_cli(&action, cmds.as_deref()),
        Command::Autonomy { level } => cli_ops::run_autonomy(&policy_path, level.as_deref()),
        Command::Undo {
            action,
            dir,
            id,
            label,
            dry_run,
        } => undo::run_cli(
            &action,
            dir.as_deref(),
            id.as_deref(),
            label.as_deref(),
            dry_run,
        ),
        Command::Tui { tab } => cli_ops::run_tui(&policy_path, &tab),
    }
}

pub(crate) fn load_config(path: &Path) -> Result<Config> {
    config::load(path)
}

pub(crate) fn evaluate_command(
    config: &Config,
    compiled: &CompiledPolicy,
    policy_path: &Path,
    command: &str,
    tool_name: Option<&str>,
) -> Evaluation {
    cli_ops::evaluate_command(config, compiled, policy_path, command, tool_name)
}

struct HookEvalInput<'a> {
    agent: &'a str,
    session_id: Option<String>,
    tool_name: Option<&'a str>,
    targets: &'a [String],
    write_contents: &'a [String],
}

fn evaluate_hook_request(
    config: &Config,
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
    let ev = security::evaluate(config, compiled, policy_path, &req);
    (req.request_id, ev)
}

/// Resolve an `ask` verdict through the configured approval channel, bound by `request_id`.
pub(crate) fn approve(
    config: &Config,
    command: &str,
    evaluation: &Evaluation,
    request_id: Option<&str>,
) -> bool {
    let approval_config = config.approval.clone().unwrap_or_default();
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
        mode: config.mode.as_str().to_string(),
        request_id: request_id.map(str::to_string),
        source: Some("approval".to_string()),
        agent: Some(channel.to_string()),
        tool: None,
        latency_ms: None,
        rule: evaluation.rule.clone(),
        reason: Some(reason.to_string()),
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
    let started = std::time::Instant::now();
    let config = load_config(policy_path)?;
    let compiled = CompiledPolicy::compile(&config.rules)?;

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
    let payload: Value = serde_json::from_str(&input).context("hook payload is not valid JSON")?;

    let fmt = protocol::resolve_format(config.format, &payload);
    let agent = protocol::detect_agent(&payload, fmt);
    let tool_name = protocol::extract_tool_name(&payload);

    if protocol::is_post_tool_event(&payload) {
        return Ok(handle_post_tool_hook(
            &config,
            fmt,
            &agent,
            tool_name.as_deref(),
            &payload,
            started,
        ));
    }

    let targets = protocol::extract_targets(&payload, &config);
    let write_contents = if policy::is_write_tool_name(tool_name.as_deref()) {
        protocol::extract_write_contents(&payload)
    } else {
        Vec::new()
    };
    let primary_cmd = targets.first().map(String::as_str);
    let session_id = payload
        .get("session_id")
        .or_else(|| payload.get("sessionId"))
        .or_else(|| payload.get("conversationId"))
        .and_then(Value::as_str)
        .map(str::to_string);
    let (req_id, mut evaluation) = evaluate_hook_request(
        &config,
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

    let record = audit::Record {
        ts: audit::now_unix(),
        action: evaluation.action.as_str().to_string(),
        mode: config.mode.as_str().to_string(),
        request_id: Some(req_id.clone()),
        source: Some("hook".to_string()),
        agent: Some(agent),
        tool: tool_name.clone(),
        latency_ms: Some(elapsed_ms),
        rule: evaluation.rule.clone(),
        reason: evaluation.reason.clone(),
        command: primary_cmd.map(audit::redact),
    };
    if let Err(err) = audit::append(&config.audit, &record) {
        eprintln!("agent-gate: warning: failed to write audit log: {err:#}");
        if config.audit.fail_closed && evaluation.action != Action::Block {
            evaluation = Evaluation {
                action: Action::Block,
                rule: Some("audit-fail-closed".to_string()),
                reason: Some(format!("audit log unavailable (fail closed) - {err}")),
            };
        }
    }
    alerts::notify(
        config.alerts.as_ref().and_then(|a| a.webhook.as_ref()),
        "hook",
        config.mode,
        primary_cmd,
        &evaluation,
    );

    if config.mode == Mode::Observe {
        emit_allow(fmt);
        return Ok(ExitCode::SUCCESS);
    }

    match evaluation.action {
        Action::Allow => {
            emit_allow(fmt);
            Ok(ExitCode::SUCCESS)
        }
        action if fmt == Format::Claude => {
            let decision = match action {
                Action::Ask => "ask",
                _ => "deny",
            };
            let event = payload
                .get("hook_event_name")
                .and_then(Value::as_str)
                .filter(|name| !name.is_empty())
                .unwrap_or("PreToolUse");
            let reason = protocol::format_reason(action, primary_cmd, &evaluation);
            println!("{}", protocol::claude_output(event, decision, &reason));
            Ok(ExitCode::SUCCESS)
        }
        action if fmt == Format::Cursor => {
            let permission = match action {
                Action::Ask => "ask",
                _ => "deny",
            };
            let reason = protocol::format_reason(action, primary_cmd, &evaluation);
            println!("{}", protocol::cursor_output(permission, &reason));
            Ok(ExitCode::SUCCESS)
        }
        action if fmt == Format::Gemini => {
            if action == Action::Ask
                && approve(
                    &config,
                    primary_cmd.unwrap_or(""),
                    &evaluation,
                    Some(&req_id),
                )
            {
                println!(r#"{{"decision":"allow"}}"#);
                return Ok(ExitCode::SUCCESS);
            }
            let reason = protocol::format_reason(action, primary_cmd, &evaluation);
            println!("{}", protocol::gemini_output("deny", &reason));
            Ok(ExitCode::SUCCESS)
        }
        action if fmt == Format::Antigravity => {
            let decision = match action {
                Action::Ask => "ask",
                _ => "deny",
            };
            let reason = protocol::format_reason(action, primary_cmd, &evaluation);
            println!("{}", protocol::antigravity_output(decision, &reason));
            Ok(ExitCode::SUCCESS)
        }
        Action::Ask => {
            if approve(
                &config,
                primary_cmd.unwrap_or(""),
                &evaluation,
                Some(&req_id),
            ) {
                return Ok(ExitCode::SUCCESS);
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
    config: &Config,
    fmt: Format,
    agent: &str,
    tool_name: Option<&str>,
    payload: &Value,
    started: std::time::Instant,
) -> ExitCode {
    let outputs = protocol::extract_output_texts(payload);
    let session_id = payload
        .get("session_id")
        .or_else(|| payload.get("sessionId"))
        .or_else(|| payload.get("conversationId"))
        .and_then(Value::as_str);
    taint::record_post_tool_taint(
        config,
        &config.audit.path,
        session_id,
        tool_name,
        "post-hook",
    );
    let source_path = Path::new("post-tool-output");
    let mut hit: Option<(String, String)> = None;
    for text in &outputs {
        for f in scan::scan_text(source_path, text) {
            if f.severity == scan::Severity::High
                && (f.rule == "prompt-injection" || f.rule == "unicode-smuggling")
            {
                hit = Some((f.rule, f.message));
                break;
            }
        }
        if hit.is_some() {
            break;
        }
    }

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
        mode: config.mode.as_str().to_string(),
        request_id: Some(security::generate_request_id()),
        source: Some("post-hook".to_string()),
        agent: Some(agent.to_string()),
        tool: tool_name.map(str::to_string),
        latency_ms: Some(elapsed_ms),
        rule: eval.rule.clone(),
        reason: eval.reason.clone(),
        command: Some(format!("post-tool:{}", tool_name.unwrap_or("output"))),
    };
    if let Err(err) = audit::append(&config.audit, &record) {
        eprintln!("agent-gate: warning: failed to write audit log: {err:#}");
    }
    alerts::notify(
        config.alerts.as_ref().and_then(|a| a.webhook.as_ref()),
        "post-hook",
        config.mode,
        tool_name,
        &eval,
    );

    if config.mode == Mode::Observe {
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

fn run_check(policy_path: &Path) -> Result<ExitCode> {
    let config = load_config(policy_path)?;
    let _compiled = CompiledPolicy::compile(&config.rules)?;
    let mut warnings = config::lint_schema(policy_path)?;
    warnings.extend(policy::lint_rules(&config.rules));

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
        "agent-gate: policy OK ({}, mode={}, self_protect={}, auto_extract={}, rules={}, ast={})",
        policy_path.display(),
        config.mode.as_str(),
        if config.self_protect { "on" } else { "off" },
        if config.auto_extract { "on" } else { "off" },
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
