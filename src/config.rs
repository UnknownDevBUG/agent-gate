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
}

impl SandboxConfig {
    fn is_default(&self) -> bool {
        self.deny_read.is_empty()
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
            SandboxConfig { deny_read }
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
            "policy omits `version: 1` (v0.x compatibility mode — add `version: 1` to lock schema v1)"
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

#[derive(Debug, Clone)]
pub struct AllowRuleSpec {
    pub name: Option<String>,
    pub tool: Option<String>,
    pub pattern: String,
    pub reason: Option<String>,
}

/// Build an exact-match regex pattern for a literal command string (used by Quick-Allow).
pub fn exact_command_pattern(cmd: &str) -> String {
    format!("^{}$", regex::escape(cmd.trim()))
}

fn yaml_single_quoted(value: &str) -> String {
    format!("'{}'", value.replace('\'', "''"))
}

fn auto_allow_rule_name(tool: Option<&str>, pattern: &str) -> String {
    let mut slug = String::new();
    for ch in pattern.chars() {
        if ch.is_ascii_alphanumeric() {
            slug.push(ch.to_ascii_lowercase());
            if slug.len() >= 24 {
                break;
            }
        } else if !slug.ends_with('-') && !slug.is_empty() {
            slug.push('-');
        }
    }
    let slug = slug.trim_matches('-');
    let slug = if slug.is_empty() { "custom" } else { slug };
    match tool.map(str::trim).filter(|t| !t.is_empty()) {
        Some(t) => format!("allow-{}-{}", t.to_ascii_lowercase(), slug),
        None => format!("allow-{slug}"),
    }
}

/// Insert a formatted YAML rule block at the top of `rules:` while preserving existing comments.
pub fn insert_rule_top_yaml(yaml_text: &str, rule_block: &str) -> String {
    let mut out: Vec<String> = Vec::new();
    let mut inserted = false;
    for line in yaml_text.lines() {
        let trimmed = line.trim();
        if !inserted && !line.starts_with(' ') && !line.starts_with('\t') {
            if trimmed == "rules: []" || trimmed == "rules:[]" {
                out.push("rules:".to_string());
                out.push(rule_block.to_string());
                inserted = true;
                continue;
            }
            if trimmed == "rules:" || trimmed.starts_with("rules: #") {
                out.push(line.to_string());
                out.push(rule_block.to_string());
                inserted = true;
                continue;
            }
        }
        out.push(line.to_string());
    }
    if !inserted {
        if !out.is_empty() && !out.last().is_some_and(|l| l.is_empty()) {
            out.push(String::new());
        }
        out.push("rules:".to_string());
        out.push(rule_block.to_string());
    }
    let mut joined = out.join("\n");
    joined.push('\n');
    joined
}

/// Prepend a narrow `allow` rule to the top of `policy_path` (first-match precedence).
/// Validates regex and resulting YAML, refuses to mutate OS-locked policies, and writes atomically.
pub fn prepend_allow_rule(policy_path: &Path, spec: &AllowRuleSpec) -> Result<String> {
    let pattern = spec.pattern.trim();
    if pattern.is_empty() {
        bail!("allow pattern cannot be empty");
    }
    regex::Regex::new(pattern).with_context(|| format!("invalid regex pattern '{pattern}'"))?;

    let resolved = audit::resolve_path(policy_path);
    if !resolved.exists() {
        bail!(
            "policy file {} not found (run `agent-gate setup` or `agent-gate init` first)",
            resolved.display()
        );
    }
    if crate::lock::is_locked(&resolved) {
        bail!(
            "policy file {} is OS-locked — run `agent-gate unlock` before adding allow rules",
            resolved.display()
        );
    }

    let raw = fs::read_to_string(&resolved)
        .with_context(|| format!("cannot read policy file {}", resolved.display()))?;
    let existing = load(&resolved)?;
    let base_name = spec
        .name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| auto_allow_rule_name(spec.tool.as_deref(), pattern));
    let mut rule_name = base_name.clone();
    let mut suffix = 2usize;
    while existing.rules.iter().any(|r| r.name == rule_name) {
        rule_name = format!("{base_name}-{suffix}");
        suffix += 1;
    }

    let reason = spec
        .reason
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("explicit quick-allow override");

    let mut block_lines = vec![format!("  - name: {}", yaml_single_quoted(&rule_name))];
    if let Some(tool) = spec
        .tool
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        block_lines.push(format!("    tool: {}", yaml_single_quoted(tool)));
    }
    block_lines.push(format!("    pattern: {}", yaml_single_quoted(pattern)));
    block_lines.push("    action: allow".to_string());
    block_lines.push(format!("    reason: {}", yaml_single_quoted(reason)));
    let rule_block = block_lines.join("\n");

    let updated = insert_rule_top_yaml(&raw, &rule_block);
    let parsed: Config = serde_yaml_ng::from_str(&updated).with_context(|| {
        format!(
            "updated policy {} would be invalid YAML",
            resolved.display()
        )
    })?;
    crate::policy::CompiledPolicy::compile(&parsed.rules)
        .context("updated policy rules failed to compile")?;

    let tmp = resolved.with_extension(format!("yaml.tmp.{}", std::process::id()));
    fs::write(&tmp, &updated)
        .with_context(|| format!("cannot write temporary policy {}", tmp.display()))?;
    if let Err(err) = fs::rename(&tmp, &resolved) {
        let _ = fs::remove_file(&tmp);
        return Err(err)
            .with_context(|| format!("cannot atomically replace {}", resolved.display()));
    }
    Ok(rule_name)
}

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
