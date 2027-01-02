//! Connector, approval, and webhook channel configuration types.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use super::Action;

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

/// Local desktop approval mode for `ask` rules when no native IDE prompt or Telegram is active.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum LocalApprovalMode {
    /// Disabled: fail closed unless Telegram or an IDE hook handles `ask`.
    #[default]
    Off,
    /// Native OS popup dialog on interactive desktop sessions (fail closed on SSH/CI/headless).
    Auto,
}

impl LocalApprovalMode {
    pub fn as_str(self) -> &'static str {
        match self {
            LocalApprovalMode::Off => "off",
            LocalApprovalMode::Auto => "auto",
        }
    }
}

/// Out-of-band or local desktop approval channel; absent means `ask` = block (fail closed).
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct ApprovalConfig {
    pub timeout_secs: u64,
    #[serde(default)]
    pub local: LocalApprovalMode,
    #[serde(default = "default_lease_mins")]
    pub lease_mins: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub telegram: Option<TelegramConfig>,
}

fn default_lease_mins() -> u64 {
    15
}

impl Default for ApprovalConfig {
    fn default() -> Self {
        Self {
            timeout_secs: 60,
            local: LocalApprovalMode::Off,
            lease_mins: default_lease_mins(),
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
