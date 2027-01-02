//! CLI argument and subcommand definitions (`clap`).

use std::path::PathBuf;

use clap::{Parser, Subcommand};

use crate::lockfile;

pub(crate) const DEFAULT_POLICY_FILE: &str = "agent-gate.yaml";

#[derive(Debug, Parser)]
#[command(
    name = "agent-gate",
    version,
    about = "Universal single-binary security gate for AI coding agents"
)]
pub(crate) struct Cli {
    /// Path to the policy file (default: AGENT_GATE_POLICY, ./agent-gate.yaml, or ~/.config/agent-gate.yaml)
    #[arg(long, global = true, env = "AGENT_GATE_POLICY", value_name = "FILE")]
    pub policy: Option<PathBuf>,

    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub(crate) enum Command {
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
    /// Scan a repository before opening an AI agent for pre-trust hooks, rogue MCP, and lifecycle scripts
    ScanRepo {
        /// Repository directory to inspect (default: current directory)
        #[arg(default_value = ".")]
        path: PathBuf,
        /// Print findings as JSON
        #[arg(long)]
        json: bool,
    },
    /// Verify a package for typosquatting, direct URLs, OSV.dev malware/CVEs, and registry age
    CheckPkg {
        /// Package ecosystem (`npm`, `pypi`, or `cargo`)
        ecosystem: String,
        /// Package specifier (e.g. `lodash@4.17.21`, `requests==2.31.0`, `serde`, or URL)
        package: String,
        /// Skip live OSV.dev and registry HTTP lookups (offline typosquat and URL checks only)
        #[arg(long)]
        offline: bool,
        /// Minimum registry package age in days before warning (`0` disables age check)
        #[arg(long, default_value_t = 30)]
        min_age_days: u32,
        /// Print verification report as JSON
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
        /// Optional comma-separated command list to shim (defaults to shell, network, script, and package-manager tools)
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
