//! Out-of-band approval channel (Telegram).
//!
//! Fail closed: any error, missing token, busy channel or timeout resolves to
//! `Unavailable`, which callers treat as a block.
//!
//! Parallel hooks would race on `getUpdates` (single consumer), so a lock file
//! serializes approval requests and the read offset is persisted between runs.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime};

use anyhow::{bail, Context, Result};
use serde_json::{json, Value};

use crate::audit;
use crate::config::{ApprovalConfig, TelegramConfig};

const API: &str = "https://api.telegram.org/bot";
const LOCK_STALE: Duration = Duration::from_secs(300);
const POLL_INTERVAL: Duration = Duration::from_millis(700);
const HTTP_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    Approved,
    Denied,
    /// No channel, error or timeout — callers must block.
    Unavailable,
}

/// Ask the configured channel; never returns `Err` (errors become `Unavailable`).
pub fn request(config: &ApprovalConfig, command: &str, rule: &str, reason: &str) -> Decision {
    let Some(telegram) = config.telegram.as_ref() else {
        return Decision::Unavailable;
    };
    match ask_telegram(telegram, config.timeout_secs, command, rule, reason) {
        Ok(decision) => decision,
        Err(err) => {
            let message = scrub(&format!("{err:#}"), &token_or_empty(telegram));
            eprintln!("agent-gate: approval unavailable (fail closed): {message}");
            Decision::Unavailable
        }
    }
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
    if config.chat_id.trim().is_empty() {
        bail!("approval.telegram.chat_id is empty");
    }

    let deadline = Instant::now() + Duration::from_secs(timeout_secs);
    let state = audit::resolve_path(Path::new("~/.local/share/agent-gate"));
    fs::create_dir_all(&state)
        .with_context(|| format!("cannot create state dir {}", state.display()))?;
    let _lock = Lock::acquire(&state, deadline)?;

    let offset_path = state.join("telegram-offset");
    let mut offset = read_offset(&offset_path);
    let nonce = format!("ag{}-{}", audit::now_unix(), std::process::id());

    send_message(&token, config, command, rule, reason, &nonce, timeout_secs)
        .context("cannot send approval request")?;

    loop {
        let updates = get_updates(&token, offset).context("cannot read telegram updates")?;
        let (new_offset, matched) = scan_updates(&updates, &nonce);
        if let Some(new_offset) = new_offset {
            offset = new_offset;
            write_offset(&offset_path, offset);
        }
        if let Some((callback_id, approved)) = matched {
            answer_callback(&token, &callback_id, approved);
            return Ok(if approved {
                Decision::Approved
            } else {
                Decision::Denied
            });
        }
        if Instant::now() >= deadline {
            return Ok(Decision::Denied);
        }
        std::thread::sleep(POLL_INTERVAL.min(deadline.saturating_duration_since(Instant::now())));
    }
}

fn send_message(
    token: &str,
    config: &TelegramConfig,
    command: &str,
    rule: &str,
    reason: &str,
    nonce: &str,
    timeout_secs: u64,
) -> Result<()> {
    let text = format!(
        "agent-gate: approval required\n\ncommand: {command}\nrule: {rule}\nreason: {reason}\n\n\
         auto-deny in {timeout_secs}s"
    );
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
    post_json(&format!("{API}{token}/sendMessage"), &body)?;
    Ok(())
}

fn answer_callback(token: &str, callback_id: &str, approved: bool) {
    let body = json!({
        "callback_query_id": callback_id,
        "text": if approved { "approved" } else { "denied" },
    });
    // Best effort: the decision is already made, a failed ack must not change it.
    let _ = post_json(&format!("{API}{token}/answerCallbackQuery"), &body);
}

fn get_updates(token: &str, offset: u64) -> Result<Value> {
    let url = format!("{API}{token}/getUpdates?timeout=0&offset={offset}");
    let response = ureq::get(&url)
        .timeout(HTTP_TIMEOUT)
        .call()
        .map_err(|err| anyhow::anyhow!("getUpdates failed: {err}"))?;
    Ok(response.into_json::<Value>()?)
}

fn post_json(url: &str, body: &Value) -> Result<Value> {
    match ureq::post(url).timeout(HTTP_TIMEOUT).send_json(body) {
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
    let _ = fs::write(path, offset.to_string());
}

/// Advance the offset past every update and report our own callback, if any.
fn scan_updates(updates: &Value, nonce: &str) -> (Option<u64>, Option<(String, bool)>) {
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
        let Some(data) = callback.get("data").and_then(Value::as_str) else {
            continue;
        };
        let Some(choice) = data
            .strip_prefix(nonce)
            .and_then(|rest| rest.strip_prefix(':'))
        else {
            continue;
        };
        let id = callback
            .get("id")
            .and_then(Value::as_str)
            .unwrap_or_default();
        matched = Some((id.to_string(), choice == "allow"));
    }
    (offset, matched)
}

/// Exclusive lock file; stale locks (crashed hook) are reclaimed.
struct Lock {
    path: PathBuf,
}

impl Lock {
    fn acquire(dir: &Path, deadline: Instant) -> Result<Lock> {
        let path = dir.join("telegram.lock");
        loop {
            match fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&path)
            {
                Ok(_) => return Ok(Lock { path }),
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                    if is_stale(&path) {
                        let _ = fs::remove_file(&path);
                        continue;
                    }
                    if Instant::now() >= deadline {
                        bail!("another approval request is still in progress");
                    }
                    std::thread::sleep(Duration::from_millis(200));
                }
                Err(err) => {
                    return Err(err).with_context(|| format!("cannot lock {}", path.display()))
                }
            }
        }
    }
}

impl Drop for Lock {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

fn is_stale(path: &Path) -> bool {
    fs::metadata(path)
        .and_then(|meta| meta.modified())
        .ok()
        .and_then(|modified| SystemTime::now().duration_since(modified).ok())
        .is_some_and(|age| age > LOCK_STALE)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn updates(items: Value) -> Value {
        json!({ "ok": true, "result": items })
    }

    #[test]
    fn scan_advances_offset_and_matches_nonce() {
        let payload = updates(json!([
            {"update_id": 10, "message": {"text": "hi"}},
            {"update_id": 11, "callback_query": {"id": "cb1", "data": "ag1-2:allow"}},
        ]));
        let (offset, matched) = scan_updates(&payload, "ag1-2");
        assert_eq!(offset, Some(12));
        assert_eq!(matched, Some(("cb1".to_string(), true)));
    }

    #[test]
    fn scan_maps_deny_and_ignores_foreign_nonces() {
        let payload = updates(json!([
            {"update_id": 3, "callback_query": {"id": "cb2", "data": "ag9-9:allow"}},
            {"update_id": 4, "callback_query": {"id": "cb3", "data": "ag1-2:deny"}},
        ]));
        let (offset, matched) = scan_updates(&payload, "ag1-2");
        assert_eq!(offset, Some(5));
        assert_eq!(matched, Some(("cb3".to_string(), false)));
    }

    #[test]
    fn scan_handles_empty_result() {
        let (offset, matched) = scan_updates(&updates(json!([])), "ag1-2");
        assert_eq!(offset, None);
        assert_eq!(matched, None);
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
            telegram: None,
        };
        assert_eq!(
            request(&config, "rm -rf /", "r", "reason"),
            Decision::Unavailable
        );
    }
}
