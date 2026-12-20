//! Best-effort webhook alerts for blocked or approval-gated commands.
//!
//! Reads the target URL from an environment variable (never stored in policy YAML),
//! redacts commands before leaving the machine, and scrubs the webhook URL from any
//! error output because Slack/Discord webhook URLs contain bearer secrets.

use std::time::Duration;

use serde_json::{json, Value};

use crate::audit;
use crate::config::{Mode, WebhookConfig, WebhookFormat};
use crate::policy::Evaluation;

/// Send a redacted webhook alert when configured and matching the evaluated action.
/// Never fails the caller; network errors are logged to stderr with the URL scrubbed.
pub fn notify(
    config: Option<&WebhookConfig>,
    source: &str,
    mode: Mode,
    command: Option<&str>,
    evaluation: &Evaluation,
) {
    let Some(webhook) = config else {
        return;
    };
    if !webhook.on.contains(&evaluation.action) {
        return;
    }
    let Ok(url) = std::env::var(&webhook.url_env) else {
        return;
    };
    let url = url.trim();
    if url.is_empty() {
        return;
    }

    let payload = build_payload(webhook.format, source, mode, command, evaluation);
    let timeout = Duration::from_secs(webhook.timeout_secs.max(1));
    if let Err(err) = ureq::post(url).timeout(timeout).send_json(&payload) {
        let scrubbed = audit::redact(&err.to_string().replace(url, "[REDACTED_URL]"));
        eprintln!("agent-gate: warning: webhook alert failed: {scrubbed}");
    }
}

pub fn build_payload(
    format: WebhookFormat,
    source: &str,
    mode: Mode,
    command: Option<&str>,
    evaluation: &Evaluation,
) -> Value {
    let ts = audit::now_unix();
    let action = evaluation.action.as_str();
    let rule = evaluation.rule.as_deref().unwrap_or("-");
    let reason = evaluation.reason.as_deref().unwrap_or("-");
    let redacted_cmd = command
        .map(audit::redact)
        .unwrap_or_else(|| "-".to_string());
    let summary = format!(
        "[agent-gate] {action} ({source}, mode={}) rule={rule}: {reason}\ncommand: {redacted_cmd}",
        mode.as_str()
    );

    match format {
        WebhookFormat::Slack => json!({ "text": summary }),
        WebhookFormat::Discord => json!({ "content": summary }),
        WebhookFormat::Generic => json!({
            "event": "agent-gate.decision",
            "ts": ts,
            "time": audit::format_ts(ts),
            "source": source,
            "mode": mode.as_str(),
            "action": action,
            "rule": evaluation.rule,
            "reason": evaluation.reason,
            "command": redacted_cmd,
            "text": summary,
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Action;

    fn eval(action: Action) -> Evaluation {
        Evaluation {
            action,
            rule: Some("block-rm".to_string()),
            reason: Some("destructive".to_string()),
        }
    }

    #[test]
    fn generic_payload_redacts_secrets_and_includes_fields() {
        // Assemble the fake header at runtime so secret scanners do not flag test fixtures.
        let cmd = format!(
            "curl -H '{}: {} secret123' https://x",
            "Authorization", "Bearer"
        );
        let payload = build_payload(
            WebhookFormat::Generic,
            "hook",
            Mode::Enforce,
            Some(&cmd),
            &eval(Action::Block),
        );
        let text = payload.to_string();
        assert!(!text.contains("secret123"));
        assert_eq!(payload["action"], "block");
        assert_eq!(payload["source"], "hook");
        assert_eq!(payload["rule"], "block-rm");
    }

    #[test]
    fn slack_and_discord_use_expected_keys() {
        let slack = build_payload(
            WebhookFormat::Slack,
            "mcp",
            Mode::Observe,
            Some("rm -rf /"),
            &eval(Action::Ask),
        );
        assert!(slack.get("text").and_then(Value::as_str).is_some());

        let discord = build_payload(
            WebhookFormat::Discord,
            "shell",
            Mode::Enforce,
            Some("rm -rf /"),
            &eval(Action::Block),
        );
        assert!(discord.get("content").and_then(Value::as_str).is_some());
    }
}
