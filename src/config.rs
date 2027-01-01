use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};

use crate::audit;

const MAX_EXTENDS_DEPTH: usize = 8;
pub const CURRENT_SCHEMA_VERSION: u32 = 1;

const KNOWN_TOP_KEYS: &[&str] = &[
    "version",
    "extends",
    "mode",
    "autonomy",
    "self_protect",
    "workspace_only",
    "circuit_breaker",
    "format",
    "command_path",
    "extra_paths",
    "auto_extract",
    "connectors",
    "approval",
    "alerts",
    "audit",
    "traffic",
    "sandbox",
    "broker",
    "taint",
    "shield",
    "rules",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    Observe,
    #[default]
    Enforce,
}

impl Mode {
    pub fn as_str(self) -> &'static str {
        match self {
            Mode::Observe => "observe",
            Mode::Enforce => "enforce",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum Format {
    #[default]
    Auto,
    Claude,
    Cursor,
    Gemini,
    Antigravity,
    Generic,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Action {
    Allow,
    Ask,
    Block,
}

impl Action {
    /// Higher rank = more restrictive (used to pick the worst result).
    pub fn rank(self) -> u8 {
        match self {
            Action::Allow => 0,
            Action::Ask => 1,
            Action::Block => 2,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Action::Allow => "allow",
            Action::Ask => "ask",
            Action::Block => "block",
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct Rule {
    pub name: String,
    pub pattern: String,
    pub action: Action,
    /// Optional tool name filter (e.g. `Bash`, `Write`, or MCP tool name); empty matches any tool.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct AuditConfig {
    #[serde(default = "default_audit_path")]
    pub path: PathBuf,
    #[serde(default = "default_max_days")]
    pub max_days: u32,
    /// Maximum audit file size in MiB before oldest lines are dropped (`0` disables size cap).
    #[serde(default = "default_max_mb")]
    pub max_mb: u32,
    /// When true, block tool execution in `enforce` mode if the audit log cannot be written.
    #[serde(default)]
    pub fail_closed: bool,
}

fn default_audit_path() -> PathBuf {
    PathBuf::from("~/.local/share/agent-gate/audit.jsonl")
}

fn default_max_days() -> u32 {
    30
}

fn default_max_mb() -> u32 {
    20
}

impl Default for AuditConfig {
    fn default() -> Self {
        Self {
            path: default_audit_path(),
            max_days: default_max_days(),
            max_mb: default_max_mb(),
            fail_closed: false,
        }
    }
}

/// Retention, idle-burn detection, and optional token budget limits.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct TrafficConfig {
    pub path: PathBuf,
    pub max_days: u32,
    pub max_mb: u32,
    /// Minutes of user/guard inactivity before an outbound API call is tagged `[BG]`.
    pub idle_mins: u32,
    /// Hard hourly token ceiling for `agent-gate proxy` (`0` disables limit).
    pub hourly_token_limit: u64,
    /// Hard 24-hour token ceiling for `agent-gate proxy` (`0` disables limit).
    pub daily_token_limit: u64,
    /// Hard hourly USD spend cap for `agent-gate proxy` (`0.0` disables limit, OWASP ASI10).
    #[serde(default)]
    pub hourly_usd_limit: f64,
    /// Hard 24-hour USD spend cap for `agent-gate proxy` (`0.0` disables limit, OWASP ASI10).
    #[serde(default)]
    pub daily_usd_limit: f64,
    /// Block outbound proxy requests whose body contains live API keys or private keys (HTTP 403).
    #[serde(default = "default_true")]
    pub block_secrets: bool,
    /// Optional outbound upstream host allowlist for `agent-gate proxy` (empty = allow default routes).
    /// Supports exact host (`api.anthropic.com`, `127.0.0.1`) or wildcard suffix (`*.openai.com`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_hosts: Vec<String>,
}

impl Default for TrafficConfig {
    fn default() -> Self {
        Self {
            path: PathBuf::from("~/.local/share/agent-gate/traffic.jsonl"),
            max_days: 14,
            max_mb: 20,
            idle_mins: 5,
            hourly_token_limit: 0,
            daily_token_limit: 0,
            hourly_usd_limit: 0.0,
            daily_usd_limit: 0.0,
            block_secrets: true,
            allowed_hosts: Vec::new(),
        }
    }
}

/// Optional OS kernel sandbox customization (`agent-gate sandbox`).
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(default)]
pub struct SandboxConfig {
    /// Additional files or directories denied for read inside the OS sandbox (e.g. `~/Documents/keys`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub deny_read: Vec<PathBuf>,
    /// Optional domain allowlist for `agent-gate sandbox --allow-host` egress bridge.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allow_hosts: Vec<String>,
}

impl SandboxConfig {
    fn is_default(&self) -> bool {
        self.deny_read.is_empty() && self.allow_hosts.is_empty()
    }
}

/// Optional Secret Broker configuration (`agent-gate run --broker`, OWASP ASI03).
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(default)]
pub struct BrokerConfig {
    /// Automatically activate secret brokering whenever `agent-gate run --proxy` runs.
    #[serde(default)]
    pub enabled: bool,
    /// Optional custom env-var to allowed upstream host bindings (merged with built-in provider defaults).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub bindings: Vec<BrokerBinding>,
}

impl BrokerConfig {
    fn is_default(&self) -> bool {
        !self.enabled && self.bindings.is_empty()
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct BrokerBinding {
    pub env: String,
    pub allowed_hosts: Vec<String>,
}

/// Cross-turn session taint tracking configuration (OWASP ASI01 / ASI02).
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct TaintConfig {
    /// Enable cross-turn session taint tracking per `session_id` (default: true).
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Taint window TTL in seconds (default: 900 = 15 minutes).
    #[serde(default = "default_taint_ttl")]
    pub ttl_secs: u64,
    /// Escalation action when a single-taint session invokes an outbound/exec sink (default: ask).
    /// Sessions holding BOTH `UNTRUSTED_INPUT` and `SENSITIVE_READ` (Lethal Trifecta) always escalate to `block`.
    #[serde(default = "default_taint_escalation")]
    pub escalation: Action,
}

fn default_taint_ttl() -> u64 {
    900
}

fn default_taint_escalation() -> Action {
    Action::Ask
}

impl Default for TaintConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            ttl_secs: default_taint_ttl(),
            escalation: default_taint_escalation(),
        }
    }
}

impl TaintConfig {
    fn is_default(&self) -> bool {
        self.enabled && self.ttl_secs == default_taint_ttl() && self.escalation == Action::Ask
    }
}

/// Behavioral detection mode for Universal PATH Shield (`agent-gate shield`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum ShieldMode {
    /// Detect known AI/IDE ancestors, external agent registries, and non-TTY AI env markers.
    #[default]
    Auto,
    /// Gate every non-interactive (non-TTY) command regardless of process name (anti-masquerade).
    NonTty,
    /// Gate every shimmed command even in interactive terminals.
    All,
}

impl ShieldMode {
    pub fn as_str(self) -> &'static str {
        match self {
            ShieldMode::Auto => "auto",
            ShieldMode::NonTty => "non-tty",
            ShieldMode::All => "all",
        }
    }
}

/// Universal PATH Shield settings (`shield:` in `agent-gate.yaml`).
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(default)]
pub struct ShieldConfig {
    pub mode: ShieldMode,
}

impl ShieldConfig {
    fn is_default(&self) -> bool {
        self.mode == ShieldMode::Auto
    }
}

/// Loop circuit breaker: stops runaway agents repeating identical commands.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct CircuitBreakerConfig {
    /// Block when the same command repeats >= `max_repeats` times within `window_secs` (`0` = off).
    pub max_repeats: u32,
    pub window_secs: u64,
}

impl Default for CircuitBreakerConfig {
    fn default() -> Self {
        Self {
            max_repeats: 5,
            window_secs: 60,
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct Config {
    /// Policy schema version (`1` for v1.x; omitted is accepted for v0.x backward compatibility).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<u32>,
    /// Optional base policy file to inherit from (e.g. `~/.config/agent-gate.yaml`).
    /// Local rules evaluate before inherited rules (first match wins).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extends: Option<PathBuf>,
    #[serde(default)]
    pub mode: Mode,
    #[serde(
        default,
        skip_serializing_if = "crate::security::AutonomyLevel::is_default"
    )]
    pub autonomy: crate::security::AutonomyLevel,
    /// Block agent attempts to tamper with agent-gate policy, hook configs, or audit logs.
    #[serde(default = "default_self_protect")]
    pub self_protect: bool,
    /// When true, block Write/Edit tools targeting paths outside the current working directory.
    #[serde(default)]
    pub workspace_only: bool,
    #[serde(default)]
    pub circuit_breaker: CircuitBreakerConfig,
    #[serde(default)]
    pub format: Format,
    #[serde(default = "default_command_path")]
    pub command_path: String,
    /// Additional JSON dot-paths to inspect if `command_path` is absent (e.g. `tool_input.file_path`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extra_paths: Vec<String>,
    /// Automatically extract commands/paths from any JSON hook payload shape when
    /// `command_path` and `extra_paths` do not match (provider-agnostic fallback).
    #[serde(default = "default_true")]
    pub auto_extract: bool,
    /// Optional user-defined custom agent hook connectors (no code changes needed for new agents).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub connectors: Vec<CustomConnector>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval: Option<ApprovalConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alerts: Option<AlertsConfig>,
    #[serde(default)]
    pub audit: AuditConfig,
    #[serde(default)]
    pub traffic: TrafficConfig,
    #[serde(default, skip_serializing_if = "SandboxConfig::is_default")]
    pub sandbox: SandboxConfig,
    #[serde(default, skip_serializing_if = "BrokerConfig::is_default")]
    pub broker: BrokerConfig,
    #[serde(default, skip_serializing_if = "TaintConfig::is_default")]
    pub taint: TaintConfig,
    #[serde(default, skip_serializing_if = "ShieldConfig::is_default")]
    pub shield: ShieldConfig,
    #[serde(default)]
    pub rules: Vec<Rule>,
}

fn default_command_path() -> String {
    "tool_input.command".to_string()
}

fn default_self_protect() -> bool {
    true
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum HookStyle {
    /// Flat array of `{ "command": "..." }` entries (Cursor, Windsurf, generic).
    #[default]
    Flat,
    /// Nested `{ "matcher": "...", "hooks": [{ "type": "command", "command": "..." }] }` (Claude, Gemini).
    Nested,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct CustomConnector {
    pub name: String,
    pub config_path: PathBuf,
    pub event: String,
    #[serde(default)]
    pub style: HookStyle,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub matcher: Option<String>,
}

/// Out-of-band approval channel; absent means `ask` = block (fail closed).
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct ApprovalConfig {
    pub timeout_secs: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub telegram: Option<TelegramConfig>,
}

impl Default for ApprovalConfig {
    fn default() -> Self {
        Self {
            timeout_secs: 60,
            telegram: None,
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct TelegramConfig {
    /// Environment variable holding the bot token (never store the token in the policy file).
    pub token_env: String,
    pub chat_id: String,
    /// Optional list of Telegram user IDs permitted to click Approve/Deny.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_user_ids: Vec<i64>,
}

impl Default for TelegramConfig {
    fn default() -> Self {
        Self {
            token_env: "TELEGRAM_BOT_TOKEN".to_string(),
            chat_id: String::new(),
            allowed_user_ids: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize, Default)]
#[serde(default)]
pub struct AlertsConfig {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub webhook: Option<WebhookConfig>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum WebhookFormat {
    #[default]
    Generic,
    Slack,
    Discord,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct WebhookConfig {
    /// Environment variable holding the webhook URL (never store secret URLs in the policy file).
    pub url_env: String,
    /// Actions that trigger an alert. Defaults to `[block, ask]`.
    pub on: Vec<Action>,
    pub format: WebhookFormat,
    pub timeout_secs: u64,
}

impl Default for WebhookConfig {
    fn default() -> Self {
        Self {
            url_env: "AGENT_GATE_WEBHOOK_URL".to_string(),
            on: vec![Action::Block, Action::Ask],
            format: WebhookFormat::Generic,
            timeout_secs: 3,
        }
    }
}

impl Default for Config {
    fn default() -> Self {
        Self {
            version: Some(CURRENT_SCHEMA_VERSION),
            extends: None,
            mode: Mode::Enforce,
            autonomy: crate::security::AutonomyLevel::L2,
            self_protect: default_self_protect(),
            workspace_only: false,
            circuit_breaker: CircuitBreakerConfig::default(),
            format: Format::Auto,
            command_path: default_command_path(),
            extra_paths: Vec::new(),
            auto_extract: true,
            connectors: Vec::new(),
            approval: None,
            alerts: None,
            audit: AuditConfig::default(),
            traffic: TrafficConfig::default(),
            sandbox: SandboxConfig::default(),
            broker: BrokerConfig::default(),
            taint: TaintConfig::default(),
            shield: ShieldConfig::default(),
            rules: Vec::new(),
        }
    }
}

pub fn load(path: &Path) -> Result<Config> {
    let mut visited = HashSet::new();
    load_recursive(path, 0, &mut visited)
}

fn load_recursive(path: &Path, depth: usize, visited: &mut HashSet<PathBuf>) -> Result<Config> {
    if depth > MAX_EXTENDS_DEPTH {
        bail!(
            "policy `extends` nesting exceeds maximum depth ({MAX_EXTENDS_DEPTH}) at {}",
            path.display()
        );
    }
    let resolved = audit::resolve_path(path);
    let canon = fs::canonicalize(&resolved).unwrap_or_else(|_| resolved.clone());
    if !visited.insert(canon.clone()) {
        bail!(
            "circular policy `extends` reference detected at {}",
            resolved.display()
        );
    }
    let text = fs::read_to_string(&resolved)
        .with_context(|| format!("cannot read policy file {}", resolved.display()))?;
    let raw_val: serde_yaml_ng::Value = serde_yaml_ng::from_str(&text)
        .with_context(|| format!("invalid policy file {}", resolved.display()))?;
    let child: Config = serde_yaml_ng::from_value(raw_val.clone())
        .with_context(|| format!("invalid policy file {}", resolved.display()))?;
    if let Some(ver) = child.version {
        if ver != CURRENT_SCHEMA_VERSION {
            bail!(
                "unsupported policy schema version {ver} in {} (this binary supports version {CURRENT_SCHEMA_VERSION})",
                resolved.display()
            );
        }
    }

    let Some(parent_ref) = child.extends.as_deref() else {
        return Ok(child);
    };
    let parent_path = resolve_extends_path(&resolved, parent_ref);
    let parent = load_recursive(&parent_path, depth + 1, visited)?;
    Ok(merge_configs(parent, child, &raw_val))
}

fn resolve_extends_path(child_path: &Path, extends_ref: &Path) -> PathBuf {
    let text = extends_ref.to_string_lossy();
    if text == "~" || text.starts_with("~/") || extends_ref.is_absolute() {
        return audit::resolve_path(extends_ref);
    }
    child_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(|p| p.join(extends_ref))
        .unwrap_or_else(|| extends_ref.to_path_buf())
}

fn merge_configs(parent: Config, child: Config, child_raw: &serde_yaml_ng::Value) -> Config {
    let has = |key: &str| {
        child_raw
            .as_mapping()
            .is_some_and(|m| m.contains_key(serde_yaml_ng::Value::String(key.to_string())))
    };

    // Child rules evaluate FIRST (first match wins), followed by inherited parent rules.
    let mut rules = child.rules;
    rules.extend(parent.rules);

    let mut extra_paths = child.extra_paths;
    for p in parent.extra_paths {
        if !extra_paths.contains(&p) {
            extra_paths.push(p);
        }
    }

    let mut connectors = child.connectors;
    for c in parent.connectors {
        if !connectors
            .iter()
            .any(|x| x.name.eq_ignore_ascii_case(&c.name))
        {
            connectors.push(c);
        }
    }

    Config {
        version: child.version.or(parent.version),
        extends: child.extends,
        mode: if has("mode") { child.mode } else { parent.mode },
        autonomy: if has("autonomy") {
            child.autonomy
        } else {
            parent.autonomy
        },
        self_protect: if has("self_protect") {
            child.self_protect
        } else {
            parent.self_protect
        },
        workspace_only: if has("workspace_only") {
            child.workspace_only
        } else {
            parent.workspace_only
        },
        circuit_breaker: if has("circuit_breaker") {
            child.circuit_breaker
        } else {
            parent.circuit_breaker
        },
        format: if has("format") {
            child.format
        } else {
            parent.format
        },
        command_path: if has("command_path") {
            child.command_path
        } else {
            parent.command_path
        },
        extra_paths,
        auto_extract: if has("auto_extract") {
            child.auto_extract
        } else {
            parent.auto_extract
        },
        connectors,
        approval: if has("approval") {
            child.approval
        } else {
            parent.approval
        },
        alerts: if has("alerts") {
            child.alerts
        } else {
            parent.alerts
        },
        audit: if has("audit") {
            child.audit
        } else {
            parent.audit
        },
        traffic: if has("traffic") {
            child.traffic
        } else {
            parent.traffic
        },
        sandbox: {
            let mut deny_read = parent.sandbox.deny_read;
            for p in child.sandbox.deny_read {
                if !deny_read.contains(&p) {
                    deny_read.push(p);
                }
            }
            let mut allow_hosts = parent.sandbox.allow_hosts;
            for h in child.sandbox.allow_hosts {
                if !allow_hosts.contains(&h) {
                    allow_hosts.push(h);
                }
            }
            SandboxConfig {
                deny_read,
                allow_hosts,
            }
        },
        broker: {
            let mut bindings = parent.broker.bindings;
            for b in child.broker.bindings {
                bindings.push(b);
            }
            BrokerConfig {
                enabled: parent.broker.enabled || child.broker.enabled,
                bindings,
            }
        },
        taint: if has("taint") {
            child.taint
        } else {
            parent.taint
        },
        shield: if has("shield") {
            child.shield
        } else {
            parent.shield
        },
        rules,
    }
}

/// Inspect raw policy YAML for schema v1 migration hints and unknown top-level keys.
pub fn lint_schema(path: &Path) -> Result<Vec<String>> {
    let resolved = audit::resolve_path(path);
    let text = fs::read_to_string(&resolved)
        .with_context(|| format!("cannot read policy file {}", resolved.display()))?;
    let raw: serde_yaml_ng::Value = serde_yaml_ng::from_str(&text)
        .with_context(|| format!("invalid policy file {}", resolved.display()))?;
    let mut warnings = Vec::new();
    let Some(map) = raw.as_mapping() else {
        return Ok(warnings);
    };
    if !map.contains_key(serde_yaml_ng::Value::String("version".to_string())) {
        warnings.push(
            "policy omits `version: 1` (v0.x compatibility mode: add `version: 1` to lock schema v1)"
                .to_string(),
        );
    }
    for key in map.keys().filter_map(serde_yaml_ng::Value::as_str) {
        if !KNOWN_TOP_KEYS.contains(&key) {
            let hint = match key {
                "self-protect" => " (did you mean `self_protect`?)",
                "workspace-only" => " (did you mean `workspace_only`?)",
                "auto-extract" => " (did you mean `auto_extract`?)",
                "command-path" => " (did you mean `command_path`?)",
                "extra-paths" => " (did you mean `extra_paths`?)",
                "circuit-breaker" => " (did you mean `circuit_breaker`?)",
                _ => "",
            };
            warnings.push(format!("unknown top-level key '{key}'{hint}"));
        }
    }
    // Warn if a child policy using `extends:` weakens parent security controls.
    if let Some(extends_raw) = map
        .get(serde_yaml_ng::Value::String("extends".to_string()))
        .and_then(serde_yaml_ng::Value::as_str)
    {
        let base_path = resolve_extends_path(&resolved, Path::new(extends_raw));
        if let (Ok(parent), Ok(effective)) = (load(&base_path), load(&resolved)) {
            if parent.mode == Mode::Enforce && effective.mode == Mode::Observe {
                warnings.push(format!(
                    "policy extends '{}' but downgrades `mode: enforce` to `mode: observe`",
                    base_path.display()
                ));
            }
            if parent.self_protect && !effective.self_protect {
                warnings.push(format!(
                    "policy extends '{}' but disables `self_protect`",
                    base_path.display()
                ));
            }
            if parent.workspace_only && !effective.workspace_only {
                warnings.push(format!(
                    "policy extends '{}' but disables `workspace_only`",
                    base_path.display()
                ));
            }
            if parent.circuit_breaker.max_repeats > 0 && effective.circuit_breaker.max_repeats == 0
            {
                warnings.push(format!(
                    "policy extends '{}' but disables `circuit_breaker`",
                    base_path.display()
                ));
            }
            if parent.audit.fail_closed && !effective.audit.fail_closed {
                warnings.push(format!(
                    "policy extends '{}' but disables `audit.fail_closed`",
                    base_path.display()
                ));
            }
        }
    }
    Ok(warnings)
}

/// Persist core runtime settings (from TUI Settings tab) while preserving rules and structure.
pub fn save_runtime_settings(path: &Path, config: &Config) -> Result<()> {
    let mut doc: serde_yaml_ng::Value = if path.exists() {
        let raw = fs::read_to_string(path)
            .with_context(|| format!("cannot read policy file {}", path.display()))?;
        serde_yaml_ng::from_str(&raw)
            .with_context(|| format!("invalid policy YAML {}", path.display()))?
    } else {
        serde_yaml_ng::to_value(config)?
    };
    if let Some(root) = doc.as_mapping_mut() {
        set_map(
            root,
            "mode",
            serde_yaml_ng::Value::String(config.mode.as_str().to_string()),
        );
        set_map(
            root,
            "self_protect",
            serde_yaml_ng::Value::Bool(config.self_protect),
        );
        set_map(
            root,
            "workspace_only",
            serde_yaml_ng::Value::Bool(config.workspace_only),
        );

        let cb = ensure_submap(root, "circuit_breaker");
        set_map(
            cb,
            "max_repeats",
            serde_yaml_ng::Value::from(config.circuit_breaker.max_repeats),
        );
        set_map(
            cb,
            "window_secs",
            serde_yaml_ng::Value::from(config.circuit_breaker.window_secs),
        );

        let audit = ensure_submap(root, "audit");
        set_map(
            audit,
            "path",
            serde_yaml_ng::Value::String(config.audit.path.to_string_lossy().into_owned()),
        );
        set_map(
            audit,
            "max_days",
            serde_yaml_ng::Value::from(config.audit.max_days),
        );
        set_map(
            audit,
            "max_mb",
            serde_yaml_ng::Value::from(config.audit.max_mb),
        );

        let traffic = ensure_submap(root, "traffic");
        set_map(
            traffic,
            "path",
            serde_yaml_ng::Value::String(config.traffic.path.to_string_lossy().into_owned()),
        );
        set_map(
            traffic,
            "max_days",
            serde_yaml_ng::Value::from(config.traffic.max_days),
        );
        set_map(
            traffic,
            "max_mb",
            serde_yaml_ng::Value::from(config.traffic.max_mb),
        );
        set_map(
            traffic,
            "idle_mins",
            serde_yaml_ng::Value::from(config.traffic.idle_mins),
        );
        set_map(
            traffic,
            "hourly_token_limit",
            serde_yaml_ng::Value::from(config.traffic.hourly_token_limit),
        );
        set_map(
            traffic,
            "daily_token_limit",
            serde_yaml_ng::Value::from(config.traffic.daily_token_limit),
        );
    }
    let rendered = serde_yaml_ng::to_string(&doc)?;
    let _: Config = serde_yaml_ng::from_str(&rendered)
        .context("internal error: generated policy failed validation")?;
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    fs::write(path, rendered)
        .with_context(|| format!("cannot write policy file {}", path.display()))?;
    Ok(())
}

fn set_map(map: &mut serde_yaml_ng::Mapping, key: &str, val: serde_yaml_ng::Value) {
    map.insert(serde_yaml_ng::Value::String(key.to_string()), val);
}

fn ensure_submap<'a>(
    map: &'a mut serde_yaml_ng::Mapping,
    key: &str,
) -> &'a mut serde_yaml_ng::Mapping {
    let k = serde_yaml_ng::Value::String(key.to_string());
    if !map.get(&k).is_some_and(serde_yaml_ng::Value::is_mapping) {
        map.insert(
            k.clone(),
            serde_yaml_ng::Value::Mapping(serde_yaml_ng::Mapping::new()),
        );
    }
    map.get_mut(&k)
        .and_then(serde_yaml_ng::Value::as_mapping_mut)
        .expect("inserted mapping")
}

pub use crate::config_allow::{exact_command_pattern, prepend_allow_rule, AllowRuleSpec};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extends_inherits_parent_fields_and_places_child_rules_first() {
        let dir = std::env::temp_dir().join(format!(
            "agent-gate-extends-{}-{}",
            audit::now_unix(),
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        let base = dir.join("base.yaml");
        let child = dir.join("child.yaml");

        fs::write(
            &base,
            "mode: observe\nworkspace_only: true\naudit:\n  max_days: 90\nrules:\n  - name: parent-block\n    pattern: 'kubectl'\n    action: block\n",
        )
        .unwrap();
        fs::write(
            &child,
            "extends: ./base.yaml\nrules:\n  - name: child-allow\n    pattern: 'kubectl get'\n    action: allow\n",
        )
        .unwrap();

        let cfg = load(&child).unwrap();
        assert_eq!(cfg.mode, Mode::Observe);
        assert!(cfg.workspace_only);
        assert_eq!(cfg.audit.max_days, 90);
        assert_eq!(cfg.rules.len(), 2);
        assert_eq!(cfg.rules[0].name, "child-allow");
        assert_eq!(cfg.rules[1].name, "parent-block");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn circular_extends_fails_closed() {
        let dir = std::env::temp_dir().join(format!(
            "agent-gate-cycle-{}-{}",
            audit::now_unix(),
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        let a = dir.join("a.yaml");
        let b = dir.join("b.yaml");
        fs::write(&a, "extends: ./b.yaml\n").unwrap();
        fs::write(&b, "extends: ./a.yaml\n").unwrap();

        let err = load(&a).unwrap_err();
        assert!(err.to_string().contains("circular"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn schema_version_rejects_future_and_lints_migration_and_typos() {
        let dir = std::env::temp_dir().join(format!(
            "agent-gate-schema-{}-{}",
            audit::now_unix(),
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();

        let future = dir.join("v99.yaml");
        fs::write(&future, "version: 99\nmode: enforce\n").unwrap();
        let err = load(&future).unwrap_err();
        assert!(err
            .to_string()
            .contains("unsupported policy schema version 99"));

        let legacy = dir.join("legacy.yaml");
        fs::write(&legacy, "mode: enforce\nself-protect: true\n").unwrap();
        assert!(load(&legacy).is_ok());
        let warnings = lint_schema(&legacy).unwrap();
        assert!(warnings.iter().any(|w| w.contains("version: 1")));
        assert!(warnings
            .iter()
            .any(|w| w.contains("did you mean `self_protect`")));

        let _ = fs::remove_dir_all(&dir);
    }
}
