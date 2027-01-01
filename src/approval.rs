//! Out-of-band approval channel (Telegram).
//!
//! Fail closed: any error, missing token, busy channel, mismatched chat/user or
//! timeout resolves to `Unavailable` / `Denied`, which callers treat as a block.
//!
//! Parallel hooks would race on `getUpdates` (single consumer), so a lock file
//! serializes approval requests and the read offset is persisted between runs.

use std::collections::hash_map::RandomState;
use std::fs;
use std::hash::{BuildHasher, Hasher};
use std::path::Path;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{bail, Context, Result};
use serde_json::{json, Value};

use crate::approval_local::{self, LeaseStore, LocalOutcome};
use crate::audit;
use crate::config::{ApprovalConfig, LocalApprovalMode, TelegramConfig};

const API: &str = "https://api.telegram.org/bot";
const MAX_LONG_POLL_SECS: u64 = 5;
const HTTP_TIMEOUT_MARGIN: Duration = Duration::from_secs(10);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    Approved,
    Denied,
    /// No channel, error or timeout: callers must block.
    Unavailable,
}

/// Ask the configured channel; never returns `Err` (errors become `Unavailable`).
#[cfg(test)]
pub fn request(config: &ApprovalConfig, command: &str, rule: &str, reason: &str) -> Decision {
    request_with_channel(config, command, rule, reason).0
}

/// Ask the configured channel (lease -> Telegram -> live TUI -> OS dialog) and return `(Decision, channel)`.
pub fn request_with_channel(
    config: &ApprovalConfig,
    command: &str,
    rule: &str,
    reason: &str,
) -> (Decision, &'static str) {
    let now = audit::now_unix();
    let tui_live = crate::approval_queue::PendingQueue::default_queue().is_live_tui_ready(now);
    let allow_local = config.local == LocalApprovalMode::Auto;
    if config.telegram.is_none() && !allow_local && !tui_live {
        return (Decision::Unavailable, "none");
    }

    let leases = LeaseStore::default_store();
    if leases.is_active(command, rule, now) {
        return (Decision::Approved, "lease");
    }

    if let Some(telegram) = config.telegram.as_ref() {
        let tg_decision = match ask_telegram(telegram, config.timeout_secs, command, rule, reason) {
            Ok(decision) => decision,
            Err(err) => {
                let message = scrub(&format!("{err:#}"), &token_or_empty(telegram));
                eprintln!("agent-gate: approval unavailable (fail closed) - {message}");
                Decision::Unavailable
            }
        };
        if tg_decision != Decision::Unavailable || (!allow_local && !tui_live) {
            return (tg_decision, "telegram");
        }
    }

    if allow_local || tui_live {
        let (outcome, channel) = approval_local::request_local_with_leases(
            &leases,
            command,
            rule,
            reason,
            config.timeout_secs,
            config.lease_mins,
            allow_local,
        );
        let decision = match outcome {
            LocalOutcome::AllowOnce | LocalOutcome::AllowLease(_) => Decision::Approved,
            LocalOutcome::Denied => Decision::Denied,
            LocalOutcome::Unavailable => Decision::Unavailable,
        };
        return (decision, channel);
    }

    (Decision::Unavailable, "none")
}

fn token_or_empty(config: &TelegramConfig) -> String {
    std::env::var(&config.token_env).unwrap_or_default()
}

/// Keep the bot token out of stderr, audit logs and any other output.
fn scrub(text: &str, token: &str) -> String {
    if token.is_empty() {
        audit::redact(text)
    } else {
        audit::redact(&text.replace(token, "***"))
    }
}

fn ask_telegram(
    config: &TelegramConfig,
    timeout_secs: u64,
    command: &str,
    rule: &str,
    reason: &str,
) -> Result<Decision> {
    let token = token_or_empty(config);
    if token.is_empty() {
        bail!("no bot token in environment variable {}", config.token_env);
    }
    let expected_chat_id = config.chat_id.trim();
    if expected_chat_id.is_empty() {
        bail!("approval.telegram.chat_id is empty");
    }

    let deadline = Instant::now() + Duration::from_secs(timeout_secs);
    let state = audit::resolve_path(Path::new("~/.local/share/agent-gate"));
    fs::create_dir_all(&state)
        .with_context(|| format!("cannot create state dir {}", state.display()))?;
    let _lock = audit::KernelFileLock::acquire_until(
        &state.join("telegram.lock"),
        deadline,
        Duration::from_millis(100),
    )
    .context("another approval request is still in progress")?;

    let offset_path = state.join("telegram-offset");
    let mut offset = read_offset(&offset_path);
    let nonce = generate_nonce();
    let prompt_text = format!(
        "agent-gate: approval required\n\ncommand: {command}\nrule: {rule}\nreason: {reason}"
    );
    let message_id = send_message(&token, config, &prompt_text, &nonce, timeout_secs)
        .context("cannot send approval request")?;

    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            if let Some(mid) = message_id {
                finalize_message(
                    &token,
                    expected_chat_id,
                    mid,
                    &prompt_text,
                    "TIMED OUT (blocked)",
                );
            }
            return Ok(Decision::Denied);
        }

        let poll_secs = remaining.as_secs().min(MAX_LONG_POLL_SECS);
        let updates =
            get_updates(&token, offset, poll_secs).context("cannot read telegram updates")?;
        let (new_offset, matched) = scan_updates(
            &updates,
            &nonce,
            expected_chat_id,
            message_id,
            &config.allowed_user_ids,
        );
        if let Some(new_offset) = new_offset {
            offset = new_offset;
            write_offset(&offset_path, offset);
        }
        if let Some((callback_id, approved)) = matched {
            answer_callback(&token, &callback_id, approved);
            if let Some(mid) = message_id {
                let status = if approved { "APPROVED" } else { "DENIED" };
                finalize_message(&token, expected_chat_id, mid, &prompt_text, status);
            }
            return Ok(if approved {
                Decision::Approved
            } else {
                Decision::Denied
            });
        }
        if poll_secs == 0 {
            let sleep_for =
                Duration::from_millis(200).min(deadline.saturating_duration_since(Instant::now()));
            if !sleep_for.is_zero() {
                std::thread::sleep(sleep_for);
            }
        }
    }
}

/// Generate an unpredictable 64-bit hex nonce (`ag<16 hex chars>`) without extra crates.
fn generate_nonce() -> String {
    if let Some(bytes) = read_os_entropy() {
        return format!("ag{:016x}", u64::from_ne_bytes(bytes));
    }
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let mut hasher = RandomState::new().build_hasher();
    hasher.write_u128(nanos);
    hasher.write_u32(std::process::id());
    format!("ag{:016x}", hasher.finish())
}

fn read_os_entropy() -> Option<[u8; 8]> {
    #[cfg(unix)]
    {
        use std::io::Read;
        let mut buf = [0u8; 8];
        let mut file = fs::File::open("/dev/urandom").ok()?;
        file.read_exact(&mut buf).ok()?;
        Some(buf)
    }
    #[cfg(not(unix))]
    {
        None
    }
}

fn send_message(
    token: &str,
    config: &TelegramConfig,
    prompt_text: &str,
    nonce: &str,
    timeout_secs: u64,
) -> Result<Option<i64>> {
    let text = format!("{prompt_text}\n\nauto-deny in {timeout_secs}s");
    let body = json!({
        "chat_id": config.chat_id,
        "text": text,
        "disable_web_page_preview": true,
        "reply_markup": {
            "inline_keyboard": [[
                {"text": "Approve", "callback_data": format!("{nonce}:allow")},
                {"text": "Deny", "callback_data": format!("{nonce}:deny")}
            ]]
        }
    });
    let resp = post_json(&format!("{API}{token}/sendMessage"), &body)?;
    Ok(resp.pointer("/result/message_id").and_then(Value::as_i64))
}

fn finalize_message(token: &str, chat_id: &str, message_id: i64, prompt_text: &str, status: &str) {
    let body = json!({
        "chat_id": chat_id,
        "message_id": message_id,
        "text": format!("{prompt_text}\n\nstatus: {status}"),
        "disable_web_page_preview": true,
        "reply_markup": { "inline_keyboard": [] }
    });
    // Best effort: the decision is already made; do not fail if editing fails.
    let _ = post_json(&format!("{API}{token}/editMessageText"), &body);
}

fn answer_callback(token: &str, callback_id: &str, approved: bool) {
    let body = json!({
        "callback_query_id": callback_id,
        "text": if approved { "approved" } else { "denied" },
    });
    let _ = post_json(&format!("{API}{token}/answerCallbackQuery"), &body);
}

fn get_updates(token: &str, offset: u64, poll_secs: u64) -> Result<Value> {
    let url = format!("{API}{token}/getUpdates?timeout={poll_secs}&offset={offset}");
    let response = ureq::get(&url)
        .timeout(HTTP_TIMEOUT_MARGIN + Duration::from_secs(poll_secs))
        .call()
        .map_err(|err| anyhow::anyhow!("getUpdates failed: {err}"))?;
    Ok(response.into_json::<Value>()?)
}

fn post_json(url: &str, body: &Value) -> Result<Value> {
    match ureq::post(url).timeout(HTTP_TIMEOUT_MARGIN).send_json(body) {
        Ok(response) => Ok(response.into_json::<Value>()?),
        Err(ureq::Error::Status(code, response)) => {
            let text = response.into_string().unwrap_or_default();
            bail!("HTTP {code}: {text}")
        }
        Err(err) => Err(anyhow::anyhow!("{err}")),
    }
}

fn read_offset(path: &Path) -> u64 {
    fs::read_to_string(path)
        .ok()
        .and_then(|text| text.trim().parse().ok())
        .unwrap_or(0)
}

fn write_offset(path: &Path, offset: u64) {
    if let Err(err) = fs::write(path, offset.to_string()) {
        eprintln!(
            "agent-gate: warning: failed to persist approval offset {}: {err}",
            path.display()
        );
    }
}

fn json_id_matches(value: Option<&Value>, expected: &str) -> bool {
    match value {
        Some(Value::String(s)) => s.trim() == expected.trim(),
        Some(Value::Number(n)) => n.to_string() == expected.trim(),
        _ => false,
    }
}

/// Advance the offset past every update and report a verified callback matching
/// our nonce, expected `chat_id`, exact sent `message_id` (when known), and optional `allowed_user_ids`.
fn scan_updates(
    updates: &Value,
    nonce: &str,
    expected_chat_id: &str,
    expected_message_id: Option<i64>,
    allowed_user_ids: &[i64],
) -> (Option<u64>, Option<(String, bool)>) {
    let mut offset = None;
    let mut matched = None;
    let Some(results) = updates.get("result").and_then(Value::as_array) else {
        return (offset, matched);
    };
    for update in results {
        if let Some(id) = update.get("update_id").and_then(Value::as_u64) {
            offset = Some(id + 1);
        }
        let Some(callback) = update.get("callback_query") else {
            continue;
        };
        if !json_id_matches(callback.pointer("/message/chat/id"), expected_chat_id) {
            continue;
        }
        if let Some(want_mid) = expected_message_id {
            let got_mid = callback
                .pointer("/message/message_id")
                .and_then(Value::as_i64);
            if got_mid != Some(want_mid) {
                continue;
            }
        }
        if !allowed_user_ids.is_empty() {
            let from_id = callback.pointer("/from/id").and_then(Value::as_i64);
            if !from_id.is_some_and(|uid| allowed_user_ids.contains(&uid)) {
                continue;
            }
        }
        let Some(data) = callback.get("data").and_then(Value::as_str) else {
            continue;
        };
        let Some(choice) = data
            .strip_prefix(nonce)
            .and_then(|rest| rest.strip_prefix(':'))
        else {
            continue;
        };
        if choice != "allow" && choice != "deny" {
            continue;
        }
        let id = callback
            .get("id")
            .and_then(Value::as_str)
            .unwrap_or_default();
        matched = Some((id.to_string(), choice == "allow"));
    }
    (offset, matched)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn updates(items: Value) -> Value {
        json!({ "ok": true, "result": items })
    }

    #[test]
    fn scan_advances_offset_and_matches_verified_chat() {
        let payload = updates(json!([
            {"update_id": 10, "message": {"text": "hi"}},
            {
                "update_id": 11,
                "callback_query": {
                    "id": "cb1",
                    "from": {"id": 42},
                    "message": {"chat": {"id": 12345}, "message_id": 500},
                    "data": "ag1-2:allow"
                }
            },
        ]));
        let (offset, matched) = scan_updates(&payload, "ag1-2", "12345", Some(500), &[42]);
        assert_eq!(offset, Some(12));
        assert_eq!(matched, Some(("cb1".to_string(), true)));

        // Callback from a different message_id must be rejected (prevents replay / cross-message spoof).
        let (_, wrong_mid) = scan_updates(&payload, "ag1-2", "12345", Some(501), &[42]);
        assert_eq!(wrong_mid, None);
    }

    #[test]
    fn scan_rejects_wrong_chat_id_and_unauthorized_user() {
        let payload = updates(json!([
            {
                "update_id": 20,
                "callback_query": {
                    "id": "spoof-chat",
                    "from": {"id": 42},
                    "message": {"chat": {"id": 99999}},
                    "data": "ag1-2:allow"
                }
            },
            {
                "update_id": 21,
                "callback_query": {
                    "id": "spoof-user",
                    "from": {"id": 777},
                    "message": {"chat": {"id": 12345}},
                    "data": "ag1-2:allow"
                }
            }
        ]));
        let (offset, matched) = scan_updates(&payload, "ag1-2", "12345", None, &[42]);
        assert_eq!(offset, Some(22));
        assert_eq!(matched, None);
    }

    #[test]
    fn scan_maps_deny_and_ignores_foreign_nonces() {
        let payload = updates(json!([
            {
                "update_id": 3,
                "callback_query": {
                    "id": "cb2",
                    "message": {"chat": {"id": -100123}},
                    "data": "ag9-9:allow"
                }
            },
            {
                "update_id": 4,
                "callback_query": {
                    "id": "cb3",
                    "message": {"chat": {"id": -100123}},
                    "data": "ag1-2:deny"
                }
            },
        ]));
        let (offset, matched) = scan_updates(&payload, "ag1-2", "-100123", None, &[]);
        assert_eq!(offset, Some(5));
        assert_eq!(matched, Some(("cb3".to_string(), false)));
    }

    #[test]
    fn scan_handles_empty_result() {
        let (offset, matched) = scan_updates(&updates(json!([])), "ag1-2", "12345", None, &[]);
        assert_eq!(offset, None);
        assert_eq!(matched, None);
    }

    #[test]
    fn nonce_has_expected_prefix_and_uniqueness() {
        let a = generate_nonce();
        let b = generate_nonce();
        assert!(a.starts_with("ag"));
        assert_eq!(a.len(), 18);
        assert_ne!(a, b);
    }

    #[test]
    fn scrub_removes_token() {
        let text = "https://api.telegram.org/bot123:ABC/getUpdates failed";
        let scrubbed = scrub(text, "123:ABC");
        assert!(!scrubbed.contains("123:ABC"));
        assert!(scrubbed.contains("***"));
    }

    #[test]
    fn missing_channel_is_unavailable() {
        let config = ApprovalConfig {
            timeout_secs: 1,
            local: LocalApprovalMode::Off,
            lease_mins: 15,
            telegram: None,
        };
        assert_eq!(
            request(&config, "rm -rf /", "r", "reason"),
            Decision::Unavailable
        );
    }
}
