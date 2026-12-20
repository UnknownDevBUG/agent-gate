use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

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
        }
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
    #[serde(default)]
    pub mode: Mode,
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
            mode: Mode::Enforce,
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
            rules: Vec::new(),
        }
    }
}

pub fn load(path: &Path) -> Result<Config> {
    let text = fs::read_to_string(path)
        .with_context(|| format!("cannot read policy file {}", path.display()))?;
    let config: Config = serde_yaml_ng::from_str(&text)
        .with_context(|| format!("invalid policy file {}", path.display()))?;
    Ok(config)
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
