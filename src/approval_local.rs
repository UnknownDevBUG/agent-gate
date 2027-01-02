//! Local desktop approval dialog and short-lived approval leases.
//!
//! Gives desktop users zero-config Allow/Deny prompts when an agent triggers `ASK`
//! outside a native IDE hook (such as PATH Shield, MCP proxy, or generic CLI hooks).
//! Headless, SSH, CI, and test environments fail closed (`LocalOutcome::Unavailable`).

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::audit;

const MAX_LEASES: usize = 128;
const MAX_DISPLAY_CMD: usize = 240;
const MAX_DISPLAY_REASON: usize = 160;

#[cfg(target_os = "macos")]
const MACOS_DIALOG_SCRIPT: &str = r#"on run argv
    set msg to item 1 of argv
    set leaseBtn to item 2 of argv
    set waitSecs to (item 3 of argv) as integer
    try
        display notification msg with title "agent-gate: approval required" sound name "Ping"
    end try
    activate
    set res to display dialog msg with title "agent-gate: approval required" buttons {"Deny", "Allow Once", leaseBtn} default button "Deny" cancel button "Deny" with icon caution giving up after waitSecs
    if gave up of res then return "timeout"
    return button returned of res
end run"#;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LocalOutcome {
    AllowOnce,
    AllowLease(u64),
    Denied,
    Unavailable,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ApprovalLease {
    pub key: String,
    pub rule: String,
    pub expires_at: u64,
}

/// Persistent short-lived approval leases stored under `~/.local/share/agent-gate/`.
pub struct LeaseStore {
    path: PathBuf,
}

impl LeaseStore {
    pub fn default_store() -> Self {
        let dir = audit::resolve_path(Path::new("~/.local/share/agent-gate"));
        Self {
            path: dir.join("approval-leases.json"),
        }
    }

    #[cfg(test)]
    pub fn new(path: PathBuf) -> Self {
        Self { path }
    }

    /// True if a non-expired lease matches `(command, rule)`.
    pub fn is_active(&self, command: &str, rule: &str, now: u64) -> bool {
        let key = lease_key(command, rule);
        self.load_entries()
            .into_iter()
            .any(|lease| lease.key == key && lease.expires_at > now)
    }

    /// Record a new lease for `ttl_secs`, pruning expired entries atomically under a file lock.
    #[cfg(test)]
    pub fn grant(&self, command: &str, rule: &str, ttl_secs: u64, now: u64) -> Result<()> {
        if ttl_secs == 0 {
            return Ok(());
        }
        let _lock = self.acquire_lock(Duration::from_secs(5))?;
        self.grant_locked(command, rule, ttl_secs, now)
    }

    fn grant_locked(&self, command: &str, rule: &str, ttl_secs: u64, now: u64) -> Result<()> {
        let key = lease_key(command, rule);
        let expires_at = now.saturating_add(ttl_secs);
        let mut entries: Vec<ApprovalLease> = self
            .load_entries()
            .into_iter()
            .filter(|l| l.expires_at > now && l.key != key)
            .collect();
        entries.push(ApprovalLease {
            key,
            rule: rule.to_string(),
            expires_at,
        });
        if entries.len() > MAX_LEASES {
            let drop_count = entries.len() - MAX_LEASES;
            entries.drain(0..drop_count);
        }
        self.save_entries(&entries)
    }

    fn acquire_lock(&self, wait: Duration) -> Result<audit::KernelFileLock> {
        if let Some(parent) = self.path.parent() {
            fs::create_dir_all(parent)
                .with_context(|| format!("cannot create lease dir {}", parent.display()))?;
        }
        let lock_path = self.path.with_extension("lock");
        audit::KernelFileLock::acquire_until(
            &lock_path,
            Instant::now() + wait,
            Duration::from_millis(50),
        )
    }

    fn load_entries(&self) -> Vec<ApprovalLease> {
        if is_symlink(&self.path) {
            return Vec::new();
        }
        let Ok(raw) = fs::read_to_string(&self.path) else {
            return Vec::new();
        };
        serde_json::from_str::<Vec<ApprovalLease>>(&raw).unwrap_or_default()
    }

    fn save_entries(&self, entries: &[ApprovalLease]) -> Result<()> {
        if let Some(parent) = self.path.parent() {
            fs::create_dir_all(parent)
                .with_context(|| format!("cannot create lease dir {}", parent.display()))?;
        }
        let payload = serde_json::to_string_pretty(entries)?;
        atomic_write_private(&self.path, &payload)
    }
}

/// Deterministic SHA-256 key binding an approval lease to one exact `(rule, command)` pair.
pub fn lease_key(command: &str, rule: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(rule.as_bytes());
    hasher.update([0u8]);
    hasher.update(command.trim().as_bytes());
    format!("{:x}", hasher.finalize())
}

/// Return true only in an interactive local desktop session (never in CI, SSH, or cargo tests).
pub fn is_gui_available() -> bool {
    let force_gui = env_flag_true("AGENT_GATE_FORCE_GUI");
    if env_flag_true("AGENT_GATE_NO_GUI")
        || env_nonempty("CI")
        || env_nonempty("GITHUB_ACTIONS")
        || env_nonempty("SSH_CONNECTION")
        || env_nonempty("SSH_TTY")
    {
        return false;
    }
    if env_nonempty("CARGO_PKG_NAME") && !force_gui {
        return false;
    }
    platform_gui_present()
}

/// Serialized local approval (live TUI queue -> native OS dialog) with lease re-check after lock.
/// Prevents parallel tool calls from flooding the screen with duplicate prompts.
pub fn request_local_with_leases(
    leases: &LeaseStore,
    command: &str,
    rule: &str,
    reason: &str,
    timeout_secs: u64,
    lease_mins: u64,
    allow_os_dialog: bool,
) -> (LocalOutcome, &'static str) {
    let queue = crate::approval_queue::PendingQueue::default_queue();
    let tui_ready = queue.is_live_tui_ready(audit::now_unix());
    let gui_ready = allow_os_dialog && is_gui_available();
    if !tui_ready && !gui_ready {
        return (LocalOutcome::Unavailable, "none");
    }
    let wait_secs = timeout_secs.clamp(5, 300);
    let lease_mins = lease_mins.clamp(1, 120);
    let Ok(_lock) = leases.acquire_lock(Duration::from_secs(wait_secs)) else {
        return (LocalOutcome::Unavailable, "none");
    };
    if leases.is_active(command, rule, audit::now_unix()) {
        return (LocalOutcome::AllowOnce, "lease");
    }
    if queue.is_live_tui_ready(audit::now_unix()) {
        let outcome = queue.request(command, rule, reason, wait_secs, lease_mins);
        if outcome != LocalOutcome::Unavailable {
            return finish_outcome(leases, command, rule, outcome, "tui-approval", "tui-lease");
        }
    }
    if !gui_ready {
        return (LocalOutcome::Unavailable, "none");
    }
    let lease_label = format!("Allow {lease_mins}m");
    let body = format_dialog_body(command, rule, reason);
    let outcome = run_platform_dialog(&body, &lease_label, wait_secs, lease_mins);
    finish_outcome(
        leases,
        command,
        rule,
        outcome,
        "local-dialog",
        "local-lease",
    )
}

fn finish_outcome(
    leases: &LeaseStore,
    command: &str,
    rule: &str,
    outcome: LocalOutcome,
    once_channel: &'static str,
    lease_channel: &'static str,
) -> (LocalOutcome, &'static str) {
    match outcome {
        LocalOutcome::AllowOnce => (LocalOutcome::AllowOnce, once_channel),
        LocalOutcome::AllowLease(ttl_secs) => {
            if let Err(err) = leases.grant_locked(command, rule, ttl_secs, audit::now_unix()) {
                eprintln!("agent-gate: warning: failed to save approval lease: {err:#}");
            }
            (LocalOutcome::AllowLease(ttl_secs), lease_channel)
        }
        LocalOutcome::Denied => (LocalOutcome::Denied, once_channel),
        LocalOutcome::Unavailable => (LocalOutcome::Unavailable, "none"),
    }
}

pub fn format_dialog_body(command: &str, rule: &str, reason: &str) -> String {
    let cmd = truncate_chars(&sanitize_dialog_text(command.trim()), MAX_DISPLAY_CMD);
    let why = truncate_chars(&sanitize_dialog_text(reason.trim()), MAX_DISPLAY_REASON);
    let clean_rule = sanitize_dialog_text(rule.trim());
    format!("Rule: {clean_rule}\nReason: {why}\n\nCommand:\n{cmd}")
}

pub(crate) fn sanitize_dialog_text(text: &str) -> String {
    text.chars()
        .filter(|&c| c == '\n' || c == '\t' || (!c.is_control() && c != '\u{202E}'))
        .collect()
}

#[cfg(any(target_os = "macos", test))]
pub fn parse_dialog_choice(raw: &str, lease_label: &str, lease_mins: u64) -> LocalOutcome {
    let trimmed = raw.trim();
    if trimmed == "Allow Once" {
        LocalOutcome::AllowOnce
    } else if trimmed == lease_label {
        LocalOutcome::AllowLease(lease_mins.saturating_mul(60))
    } else {
        LocalOutcome::Denied
    }
}

#[cfg(target_os = "macos")]
fn platform_gui_present() -> bool {
    Path::new("/usr/bin/osascript").is_file()
}

#[cfg(target_os = "linux")]
fn platform_gui_present() -> bool {
    env_nonempty("DISPLAY") || env_nonempty("WAYLAND_DISPLAY")
}

#[cfg(target_os = "windows")]
fn platform_gui_present() -> bool {
    true
}

#[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
fn platform_gui_present() -> bool {
    false
}

#[cfg(target_os = "macos")]
fn run_platform_dialog(
    body: &str,
    lease_label: &str,
    wait_secs: u64,
    lease_mins: u64,
) -> LocalOutcome {
    // Call /usr/bin/osascript directly to bypass PATH shims and pass values strictly via argv.
    let output = Command::new("/usr/bin/osascript")
        .arg("-e")
        .arg(MACOS_DIALOG_SCRIPT)
        .arg("--")
        .arg(body)
        .arg(lease_label)
        .arg(wait_secs.to_string())
        .output();
    match output {
        Ok(out) if out.status.success() => {
            let choice = String::from_utf8_lossy(&out.stdout);
            parse_dialog_choice(&choice, lease_label, lease_mins)
        }
        Ok(_) => LocalOutcome::Denied,
        Err(_) => LocalOutcome::Unavailable,
    }
}

#[cfg(target_os = "linux")]
fn run_platform_dialog(
    body: &str,
    lease_label: &str,
    wait_secs: u64,
    lease_mins: u64,
) -> LocalOutcome {
    let zenity = Command::new("zenity")
        .args([
            "--question",
            "--title=agent-gate: approval required",
            "--default-cancel",
            "--ok-label=Allow Once",
            "--cancel-label=Deny",
            &format!("--extra-button={lease_label}"),
            &format!("--timeout={wait_secs}"),
            &format!("--text={body}"),
        ])
        .output();
    if let Ok(out) = zenity {
        if out.status.success() {
            return LocalOutcome::AllowOnce;
        }
        let stdout = String::from_utf8_lossy(&out.stdout);
        if stdout.trim() == lease_label {
            return LocalOutcome::AllowLease(lease_mins.saturating_mul(60));
        }
        return LocalOutcome::Denied;
    }
    let kdialog = Command::new("kdialog")
        .args([
            "--title",
            "agent-gate: approval required",
            "--warningyesno",
            body,
        ])
        .status();
    match kdialog {
        Ok(st) if st.success() => LocalOutcome::AllowOnce,
        Ok(_) => LocalOutcome::Denied,
        Err(_) => LocalOutcome::Unavailable,
    }
}

#[cfg(target_os = "windows")]
fn run_platform_dialog(
    body: &str,
    _lease_label: &str,
    _wait_secs: u64,
    lease_mins: u64,
) -> LocalOutcome {
    let script = concat!(
        "Add-Type -AssemblyName System.Windows.Forms; ",
        "$r = [System.Windows.Forms.MessageBox]::Show(",
        "$env:AGENT_GATE_DIALOG_MSG, 'agent-gate: approval required', ",
        "'YesNoCancel', 'Warning', 'Button3'); ",
        "Write-Output $r"
    );
    let prompt = format!("{body}\n\nYes = Allow Once | No = Allow {lease_mins}m | Cancel = Deny");
    let output = Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", script])
        .env("AGENT_GATE_DIALOG_MSG", prompt)
        .output();
    match output {
        Ok(out) if out.status.success() => match String::from_utf8_lossy(&out.stdout).trim() {
            "Yes" => LocalOutcome::AllowOnce,
            "No" => LocalOutcome::AllowLease(lease_mins.saturating_mul(60)),
            _ => LocalOutcome::Denied,
        },
        Ok(_) => LocalOutcome::Denied,
        Err(_) => LocalOutcome::Unavailable,
    }
}

#[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
fn run_platform_dialog(
    _body: &str,
    _lease_label: &str,
    _wait_secs: u64,
    _lease_mins: u64,
) -> LocalOutcome {
    LocalOutcome::Unavailable
}

fn env_nonempty(key: &str) -> bool {
    std::env::var_os(key).is_some_and(|v| !v.is_empty())
}

fn env_flag_true(key: &str) -> bool {
    std::env::var(key)
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false)
}

pub(crate) fn is_symlink(path: &Path) -> bool {
    path.symlink_metadata()
        .is_ok_and(|m| m.file_type().is_symlink())
}

pub(crate) fn atomic_write_private(path: &Path, content: &str) -> Result<()> {
    if is_symlink(path) {
        bail!("refusing to write symlink {}", path.display());
    }
    let tmp = path.with_extension(format!("tmp.{}", std::process::id()));
    fs::write(&tmp, content).with_context(|| format!("cannot write {}", tmp.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
    }
    if let Err(err) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(err).with_context(|| format!("cannot replace {}", path.display()));
    }
    Ok(())
}

pub(crate) fn truncate_chars(text: &str, max_chars: usize) -> String {
    if text.chars().count() <= max_chars {
        return text.to_string();
    }
    let mut out: String = text.chars().take(max_chars.saturating_sub(3)).collect();
    out.push_str("...");
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_dialog_choice_maps_allow_once_lease_and_fail_closed_deny() {
        assert_eq!(
            parse_dialog_choice("Allow Once\n", "Allow 15m", 15),
            LocalOutcome::AllowOnce
        );
        assert_eq!(
            parse_dialog_choice("Allow 15m", "Allow 15m", 15),
            LocalOutcome::AllowLease(900)
        );
        assert_eq!(
            parse_dialog_choice("Deny", "Allow 15m", 15),
            LocalOutcome::Denied
        );
        assert_eq!(
            parse_dialog_choice("timeout", "Allow 15m", 15),
            LocalOutcome::Denied
        );
        assert_eq!(
            parse_dialog_choice("", "Allow 15m", 15),
            LocalOutcome::Denied
        );
    }

    #[test]
    fn lease_store_grants_matches_and_expires_by_command_and_rule() {
        let dir = std::env::temp_dir().join(format!(
            "agent-gate-lease-{}-{}",
            audit::now_unix(),
            std::process::id()
        ));
        let store = LeaseStore::new(dir.join("leases.json"));
        let now = 1_700_000_000;

        assert!(!store.is_active("git push origin main", "ask-git-push", now));
        store
            .grant("git push origin main", "ask-git-push", 900, now)
            .unwrap();

        assert!(store.is_active("git push origin main", "ask-git-push", now + 10));
        // Different command or different rule must NOT share a lease.
        assert!(!store.is_active("git push --force", "ask-git-push", now + 10));
        assert!(!store.is_active("git push origin main", "other-rule", now + 10));
        // Expired lease must fail closed.
        assert!(!store.is_active("git push origin main", "ask-git-push", now + 900));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn gui_is_disabled_under_cargo_test_by_default() {
        assert!(!is_gui_available());
    }

    #[test]
    fn dialog_body_truncates_and_sanitizes_control_chars() {
        let long = format!("echo \0\x1b[31m\u{202E}{}", "x".repeat(400));
        let body = format_dialog_body(&long, "ask-curl", "outbound\0fetch");
        assert!(body.contains("Rule: ask-curl"));
        assert!(body.contains("..."));
        assert!(!body.contains('\0'));
        assert!(!body.contains('\x1b'));
        assert!(!body.contains('\u{202E}'));
        assert!(body.len() < 350);
    }

    #[cfg(unix)]
    #[test]
    fn lease_store_rejects_symlink_target() {
        use std::os::unix::fs::symlink;
        let dir = std::env::temp_dir().join(format!(
            "agent-gate-lease-sym-{}-{}",
            audit::now_unix(),
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        let target = dir.join("real.json");
        fs::write(&target, "[]").unwrap();
        let link = dir.join("leases.json");
        symlink(&target, &link).unwrap();

        let store = LeaseStore::new(link);
        assert!(store.grant("git push", "ask-git-push", 900, 1000).is_err());
        assert!(!store.is_active("git push", "ask-git-push", 1001));
        let _ = fs::remove_dir_all(&dir);
    }
}
