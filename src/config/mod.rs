mod channels;
mod loader;

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

pub(super) const MAX_EXTENDS_DEPTH: usize = 8;
pub const CURRENT_SCHEMA_VERSION: u32 = 1;

pub(super) const KNOWN_TOP_KEYS: &[&str] = &[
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
    "supply_chain",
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

/// Package supply-chain guard settings (`supply_chain:` in `agent-gate.yaml`, OWASP ASI04).
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct SupplyChainConfig {
    /// Enable offline typosquat/slopsquat and direct-URL install detection (default: true).
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Opt-in live OSV.dev + official registry verification during hook/shell/shield evaluation.
    #[serde(default)]
    pub verify: bool,
    /// Flag newly published packages younger than N days as `ask` during live verify (0 = off).
    #[serde(default = "default_min_age_days")]
    pub min_age_days: u32,
    /// HTTP timeout in seconds for live OSV/registry checks (default: 4s).
    #[serde(default = "default_verify_timeout_secs")]
    pub timeout_secs: u64,
    /// Block instead of asking when live verification fails due to network/timeout errors.
    #[serde(default)]
    pub fail_closed: bool,
    /// Block instead of asking on direct URL/git package installs (`pip install git+https://...`).
    #[serde(default)]
    pub block_direct_urls: bool,
}

fn default_min_age_days() -> u32 {
    30
}

fn default_verify_timeout_secs() -> u64 {
    4
}

impl Default for SupplyChainConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            verify: false,
            min_age_days: default_min_age_days(),
            timeout_secs: default_verify_timeout_secs(),
            fail_closed: false,
            block_direct_urls: false,
        }
    }
}

impl SupplyChainConfig {
    fn is_default(&self) -> bool {
        self.enabled
            && !self.verify
            && self.min_age_days == default_min_age_days()
            && self.timeout_secs == default_verify_timeout_secs()
            && !self.fail_closed
            && !self.block_direct_urls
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
    #[serde(default, skip_serializing_if = "SupplyChainConfig::is_default")]
    pub supply_chain: SupplyChainConfig,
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
            supply_chain: SupplyChainConfig::default(),
            rules: Vec::new(),
        }
    }
}

pub use crate::config_allow::{
    exact_command_pattern, prepend_allow_rule, save_runtime_settings, AllowRuleSpec,
};
pub use channels::*;
pub use loader::{lint_schema, load};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit;
    use std::fs;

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
