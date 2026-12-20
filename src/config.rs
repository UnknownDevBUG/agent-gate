use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde::Deserialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Default)]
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum Format {
    #[default]
    Auto,
    Claude,
    Generic,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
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

#[derive(Debug, Clone, Deserialize)]
pub struct Rule {
    pub name: String,
    pub pattern: String,
    pub action: Action,
    #[serde(default)]
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct AuditConfig {
    #[serde(default = "default_audit_path")]
    pub path: PathBuf,
    #[serde(default = "default_max_days")]
    pub max_days: u32,
}

fn default_audit_path() -> PathBuf {
    PathBuf::from("~/.local/share/agent-gate/audit.jsonl")
}

fn default_max_days() -> u32 {
    30
}

impl Default for AuditConfig {
    fn default() -> Self {
        Self {
            path: default_audit_path(),
            max_days: default_max_days(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct Config {
    pub mode: Mode,
    #[serde(default)]
    pub format: Format,
    pub command_path: String,
    #[serde(default)]
    pub approval: Option<ApprovalConfig>,
    pub audit: AuditConfig,
    pub rules: Vec<Rule>,
}

/// Out-of-band approval channel; absent means `ask` = block (fail closed).
#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct ApprovalConfig {
    pub timeout_secs: u64,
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

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct TelegramConfig {
    /// Environment variable holding the bot token (never store the token in the policy file).
    pub token_env: String,
    pub chat_id: String,
}

impl Default for TelegramConfig {
    fn default() -> Self {
        Self {
            token_env: "TELEGRAM_BOT_TOKEN".to_string(),
            chat_id: String::new(),
        }
    }
}

impl Default for Config {
    fn default() -> Self {
        Self {
            mode: Mode::Enforce,
            format: Format::Auto,
            command_path: "tool_input.command".to_string(),
            approval: None,
            audit: AuditConfig::default(),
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
