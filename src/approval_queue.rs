//! File-backed live pending-approval queue for `agent-gate tui`.
//!
//! Zero daemon, zero open ports: when a verified human runs `agent-gate tui`, it
//! refreshes `tui.heartbeat` under `~/.local/share/agent-gate/pending/`. Active `ASK`
//! checks detect the live TUI, write a `<id>.req.json` file (`0600`), and wait for
//! the human to press `[y]` (Allow Once), `[t]` (Allow 15m), or `[n]` (Deny).
//! Closing the TUI or timing out fails closed automatically.

use std::fs;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};

use crossterm::event::KeyCode;
use ratatui::layout::Rect;
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Paragraph};
use ratatui::Frame;

use crate::approval_local::{
    atomic_write_private, is_symlink, sanitize_dialog_text, truncate_chars, LocalOutcome,
};
use crate::audit;
use crate::security;

const HEARTBEAT_FILE: &str = "tui.heartbeat";
const HEARTBEAT_TTL_SECS: u64 = 4;
const POLL_INTERVAL: Duration = Duration::from_millis(80);
const MAX_PENDING_CMD: usize = 240;
const MAX_PENDING_REASON: usize = 160;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PendingApproval {
    pub id: String,
    pub ts: u64,
    pub expires_at: u64,
    pub rule: String,
    pub reason: String,
    pub command: String,
    pub lease_mins: u64,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum QueueDecision {
    AllowOnce,
    AllowLease,
    Deny,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct ApprovalReply {
    id: String,
    decision: QueueDecision,
}

/// Manages `~/.local/share/agent-gate/pending/` for live in-TUI approvals.
#[derive(Debug, Clone)]
pub struct PendingQueue {
    dir: PathBuf,
}

impl PendingQueue {
    pub fn default_queue() -> Self {
        let base = audit::resolve_path(Path::new("~/.local/share/agent-gate"));
        Self {
            dir: base.join("pending"),
        }
    }

    #[cfg(test)]
    pub fn new(dir: PathBuf) -> Self {
        Self { dir }
    }

    pub fn touch_heartbeat(&self, now: u64) -> Result<()> {
        self.ensure_dir()?;
        let path = self.dir.join(HEARTBEAT_FILE);
        atomic_write_private(&path, &format!("{now}\n"))
    }

    pub fn clear_heartbeat(&self) {
        let _ = fs::remove_file(self.dir.join(HEARTBEAT_FILE));
    }

    /// True if a live TUI heartbeat was updated within `HEARTBEAT_TTL_SECS`.
    pub fn is_tui_alive(&self, now: u64) -> bool {
        let path = self.dir.join(HEARTBEAT_FILE);
        if is_symlink(&path) {
            return false;
        }
        let Ok(raw) = fs::read_to_string(&path) else {
            return false;
        };
        let Ok(ts) = raw.trim().parse::<u64>() else {
            return false;
        };
        now.saturating_sub(ts) <= HEARTBEAT_TTL_SECS
    }

    /// Production check: skips default queue during `cargo test` unless forced.
    pub fn is_live_tui_ready(&self, now: u64) -> bool {
        if std::env::var_os("AGENT_GATE_NO_TUI_QUEUE").is_some() {
            return false;
        }
        if std::env::var_os("CARGO_PKG_NAME").is_some()
            && std::env::var("AGENT_GATE_FORCE_TUI_QUEUE").as_deref() != Ok("1")
        {
            return false;
        }
        self.is_tui_alive(now)
    }

    /// Enqueue a pending request and block until the TUI replies, closes, or times out.
    pub fn request(
        &self,
        command: &str,
        rule: &str,
        reason: &str,
        timeout_secs: u64,
        lease_mins: u64,
    ) -> LocalOutcome {
        let now = audit::now_unix();
        if !self.is_tui_alive(now) {
            return LocalOutcome::Unavailable;
        }
        if self.ensure_dir().is_err() {
            return LocalOutcome::Unavailable;
        }
        let wait_secs = timeout_secs.clamp(5, 300);
        let lease_mins = lease_mins.clamp(1, 120);
        let id = security::generate_request_id();
        let req_path = self.req_path(&id);
        let res_path = self.res_path(&id);
        let payload = PendingApproval {
            id: id.clone(),
            ts: now,
            expires_at: now.saturating_add(wait_secs),
            rule: sanitize_dialog_text(rule.trim()),
            reason: truncate_chars(&sanitize_dialog_text(reason.trim()), MAX_PENDING_REASON),
            command: truncate_chars(&sanitize_dialog_text(command.trim()), MAX_PENDING_CMD),
            lease_mins,
        };
        let Ok(json) = serde_json::to_string_pretty(&payload) else {
            return LocalOutcome::Unavailable;
        };
        if atomic_write_private(&req_path, &json).is_err() {
            return LocalOutcome::Unavailable;
        }
        let _cleanup = RequestCleanupGuard {
            req_path,
            res_path: res_path.clone(),
        };

        let deadline = Instant::now() + Duration::from_secs(wait_secs);
        loop {
            if let Some(outcome) = read_reply(&res_path, &id, lease_mins) {
                return outcome;
            }
            if Instant::now() >= deadline {
                return LocalOutcome::Denied;
            }
            if !self.is_tui_alive(audit::now_unix()) {
                return LocalOutcome::Unavailable;
            }
            thread::sleep(POLL_INTERVAL);
        }
    }

    /// Return all non-expired pending approvals in FIFO order, pruning expired files.
    pub fn list_pending(&self, now: u64) -> Vec<PendingApproval> {
        let Ok(entries) = fs::read_dir(&self.dir) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for entry in entries.flatten() {
            let path = entry.path();
            if is_symlink(&path) {
                continue;
            }
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if !name.ends_with(".req.json") {
                continue;
            }
            let Ok(raw) = fs::read_to_string(&path) else {
                continue;
            };
            let Ok(item) = serde_json::from_str::<PendingApproval>(&raw) else {
                let _ = fs::remove_file(&path);
                continue;
            };
            if item.expires_at <= now {
                let _ = fs::remove_file(&path);
                continue;
            }
            out.push(item);
        }
        out.sort_by(|a, b| a.ts.cmp(&b.ts).then_with(|| a.id.cmp(&b.id)));
        out
    }

    /// Write a TUI decision for `id` atomically so the waiting caller resumes immediately.
    pub fn respond(&self, id: &str, decision: QueueDecision) -> Result<()> {
        if !is_safe_id(id) {
            bail!("invalid approval request id");
        }
        self.ensure_dir()?;
        let reply = ApprovalReply {
            id: id.to_string(),
            decision,
        };
        let json = serde_json::to_string(&reply)?;
        atomic_write_private(&self.res_path(id), &json)
    }

    fn ensure_dir(&self) -> Result<()> {
        if is_symlink(&self.dir) {
            bail!("refusing symlinked pending dir {}", self.dir.display());
        }
        fs::create_dir_all(&self.dir)
            .with_context(|| format!("cannot create pending dir {}", self.dir.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&self.dir, fs::Permissions::from_mode(0o700));
        }
        Ok(())
    }

    fn req_path(&self, id: &str) -> PathBuf {
        self.dir.join(format!("{id}.req.json"))
    }

    fn res_path(&self, id: &str) -> PathBuf {
        self.dir.join(format!("{id}.res.json"))
    }
}

/// RAII heartbeat cleaner held for the lifetime of `agent-gate tui`.
pub struct TuiHeartbeatGuard {
    queue: PendingQueue,
    active: bool,
}

impl TuiHeartbeatGuard {
    pub fn start(queue: PendingQueue, active: bool) -> Self {
        if active {
            let _ = queue.touch_heartbeat(audit::now_unix());
        }
        Self { queue, active }
    }
}

impl Drop for TuiHeartbeatGuard {
    fn drop(&mut self) {
        if self.active {
            self.queue.clear_heartbeat();
        }
    }
}

struct RequestCleanupGuard {
    req_path: PathBuf,
    res_path: PathBuf,
}

impl Drop for RequestCleanupGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.req_path);
        let _ = fs::remove_file(&self.res_path);
    }
}

fn read_reply(path: &Path, expected_id: &str, lease_mins: u64) -> Option<LocalOutcome> {
    if is_symlink(path) {
        return None;
    }
    let raw = fs::read_to_string(path).ok()?;
    let reply: ApprovalReply = serde_json::from_str(&raw).ok()?;
    if reply.id != expected_id {
        return None;
    }
    Some(match reply.decision {
        QueueDecision::AllowOnce => LocalOutcome::AllowOnce,
        QueueDecision::AllowLease => LocalOutcome::AllowLease(lease_mins.saturating_mul(60)),
        QueueDecision::Deny => LocalOutcome::Denied,
    })
}

fn is_safe_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// Refresh TUI heartbeat and return updated pending list when changed or active.
pub fn poll_pending_queue(queue: &PendingQueue, current: &mut Vec<PendingApproval>) -> bool {
    let now = audit::now_unix();
    let _ = queue.touch_heartbeat(now);
    let next = queue.list_pending(now);
    if next != *current || !next.is_empty() {
        *current = next;
        true
    } else {
        false
    }
}

/// Reply to the head pending approval and return a human-readable status message.
pub fn resolve_head(pending: &mut Vec<PendingApproval>, decision: QueueDecision) -> Option<String> {
    let first = pending.first().cloned()?;
    let queue = PendingQueue::default_queue();
    let label = match decision {
        QueueDecision::AllowOnce => "Allowed once",
        QueueDecision::AllowLease => "Allowed (temporary lease)",
        QueueDecision::Deny => "Denied",
    };
    Some(match queue.respond(&first.id, decision) {
        Ok(()) => {
            pending.remove(0);
            format!("{label}: {} ({})", first.command, first.rule)
        }
        Err(err) => format!("Approval reply failed: {err:#}"),
    })
}

/// Map TUI shortcut keys (`y` / `t` / `n`) to a pending-approval decision.
pub fn key_to_decision(code: KeyCode) -> Option<QueueDecision> {
    match code {
        KeyCode::Char('y') | KeyCode::Char('Y') => Some(QueueDecision::AllowOnce),
        KeyCode::Char('t') | KeyCode::Char('T') => Some(QueueDecision::AllowLease),
        KeyCode::Char('n') | KeyCode::Char('N') => Some(QueueDecision::Deny),
        _ => None,
    }
}

/// Render the top amber live-approval banner inside `agent-gate tui`.
pub fn draw_pending_banner(frame: &mut Frame, area: Rect, pending: &[PendingApproval]) {
    let Some(first) = pending.first() else {
        return;
    };
    let left = first.expires_at.saturating_sub(audit::now_unix());
    let badge = Style::default()
        .fg(Color::Black)
        .bg(Color::Yellow)
        .add_modifier(Modifier::BOLD);
    let key = Style::default()
        .fg(Color::Black)
        .bg(Color::Green)
        .add_modifier(Modifier::BOLD);
    let deny = Style::default()
        .fg(Color::White)
        .bg(Color::Red)
        .add_modifier(Modifier::BOLD);
    let lines = vec![
        Line::from(vec![
            Span::styled(format!(" ASK ({left}s, 1/{}) ", pending.len()), badge),
            Span::raw(format!(" [{}] {} ", first.rule, first.command)),
        ]),
        Line::from(vec![
            Span::styled(" y ", key),
            Span::raw(" Allow Once  "),
            Span::styled(" t ", key),
            Span::raw(format!(" Allow {}m  ", first.lease_mins)),
            Span::styled(" n ", deny),
            Span::raw(format!(" Deny   ({})", first.reason)),
        ]),
    ];
    frame.render_widget(
        Paragraph::new(lines).block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(Style::default().fg(Color::Yellow))
                .title(" live approval required "),
        ),
        area,
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn heartbeat_liveness_and_queue_roundtrip_approve_lease_and_deny() {
        let dir = std::env::temp_dir().join(format!(
            "agent-gate-queue-{}-{}",
            audit::now_unix(),
            std::process::id()
        ));
        let queue = PendingQueue::new(dir.clone());
        let now = audit::now_unix();

        assert!(!queue.is_tui_alive(now));
        queue.touch_heartbeat(now).unwrap();
        assert!(queue.is_tui_alive(now + 2));
        assert!(!queue.is_tui_alive(now + 10));

        // Spawn a responder simulating a human pressing `[t]` (Allow 15m) inside TUI.
        let responder_q = queue.clone();
        let handle = thread::spawn(move || {
            for _ in 0..40 {
                let items = responder_q.list_pending(audit::now_unix());
                if let Some(first) = items.first() {
                    responder_q
                        .respond(&first.id, QueueDecision::AllowLease)
                        .unwrap();
                    return;
                }
                thread::sleep(Duration::from_millis(25));
            }
            panic!("never observed pending request in queue");
        });

        let outcome = queue.request(
            "git push origin main",
            "ask-git-push",
            "pushing commits",
            10,
            15,
        );
        handle.join().unwrap();
        assert_eq!(outcome, LocalOutcome::AllowLease(900));
        // Request and response files must be cleaned up automatically.
        assert!(queue.list_pending(audit::now_unix()).is_empty());

        queue.clear_heartbeat();
        assert!(!queue.is_tui_alive(audit::now_unix()));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn respond_rejects_path_traversal_ids() {
        let dir = std::env::temp_dir().join(format!(
            "agent-gate-queue-bad-{}-{}",
            audit::now_unix(),
            std::process::id()
        ));
        let queue = PendingQueue::new(dir.clone());
        assert!(queue.respond("../evil", QueueDecision::AllowOnce).is_err());
        assert!(queue.respond("", QueueDecision::Deny).is_err());
        let _ = fs::remove_dir_all(&dir);
    }
}
