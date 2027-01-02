//! Zero-spawn native parent process-tree inspection for vendor-agnostic AI attribution.
//!
//! Uses macOS `libSystem` (`proc_pidinfo` + `proc_pidpath`) and Linux `/proc/<pid>` directly
//! without spawning `/bin/ps` (< 0.1 ms), allowing `agent-gate shield` to distinguish human
//! interactive terminal commands from AI agent tool invocations across any vendor.

use std::path::Path;

use crate::catalog::{AI_ENV_MARKERS, AI_PROCESS_PATTERNS, IDE_HOST_PATTERNS};
use crate::config::ShieldMode;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ancestor {
    pub pid: u32,
    pub path: String,
    pub name: String,
}

/// Parse optional `AGENT_GATE_SHIELD_MODE` env override (`auto` | `non-tty` | `all`).
pub fn env_shield_mode() -> Option<ShieldMode> {
    let raw = std::env::var("AGENT_GATE_SHIELD_MODE").ok()?;
    match raw.trim().to_ascii_lowercase().as_str() {
        "auto" => Some(ShieldMode::Auto),
        "non-tty" | "nontty" | "strict" => Some(ShieldMode::NonTty),
        "all" | "paranoid" => Some(ShieldMode::All),
        _ => None,
    }
}

/// Resolve effective shield mode without full YAML parse on interactive human fast-path.
pub fn resolve_effective_shield_mode(policy_path: &Path) -> ShieldMode {
    if let Some(env_mode) = env_shield_mode() {
        return env_mode;
    }
    if is_stdin_tty() {
        return ShieldMode::Auto;
    }
    let Ok(raw) = std::fs::read_to_string(policy_path) else {
        return ShieldMode::Auto;
    };
    if !raw.contains("non-tty") && !raw.contains("shield:") {
        return ShieldMode::Auto;
    }
    crate::config::load(policy_path)
        .map(|c| c.shield.mode)
        .unwrap_or(ShieldMode::Auto)
}

/// True when any AI/MCP runtime environment marker is present (behavioral signal for non-TTY).
pub fn has_ai_env_marker() -> bool {
    AI_ENV_MARKERS
        .iter()
        .any(|k| std::env::var_os(k).is_some_and(|v| !v.is_empty()))
}

/// Detect caller using both attribution signals and behavioral `ShieldMode`.
pub fn detect_ai_caller_for_mode(mode: ShieldMode) -> Option<String> {
    let env_agent = std::env::var("AGENT_GATE_AGENT").ok();
    let forced = std::env::var("AGENT_GATE_SHIELD_FORCE")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);
    let ancestors = ancestry(10);
    classify_caller_with_signals(
        &ancestors,
        is_stdin_tty(),
        env_agent.as_deref(),
        has_ai_env_marker(),
        mode,
        forced,
    )
}

/// Pure classifier separated from OS syscalls for deterministic cross-platform testing.
pub fn classify_caller_with_signals(
    ancestors: &[Ancestor],
    stdin_tty: bool,
    env_agent: Option<&str>,
    ai_env_marker: bool,
    mode: ShieldMode,
    forced: bool,
) -> Option<String> {
    if let Some(agent) = env_agent.map(str::trim).filter(|s| !s.is_empty()) {
        return Some(agent.to_ascii_lowercase());
    }

    for anc in ancestors {
        let name_lower = anc.name.to_ascii_lowercase();
        let path_lower = anc.path.replace('\\', "/").to_ascii_lowercase();

        // Catch future external agents installed under IDE agent registries (e.g. Zed external_agents).
        if let Some(label) = extract_external_agent_name(&path_lower) {
            return Some(label);
        }

        for &(needle, label) in AI_PROCESS_PATTERNS {
            if label == "agent-gate" {
                continue;
            }
            if matches_token(&name_lower, needle) || path_segment_matches(&path_lower, needle) {
                return Some(label.to_string());
            }
        }
    }

    if !stdin_tty {
        for anc in ancestors {
            let name_lower = anc.name.to_ascii_lowercase();
            let path_lower = anc.path.replace('\\', "/").to_ascii_lowercase();
            for &(needle, label) in IDE_HOST_PATTERNS {
                if matches_token(&name_lower, needle) || path_segment_matches(&path_lower, needle) {
                    return Some(label.to_string());
                }
            }
        }
        // Behavioral fallback: unknown or renamed AI process running non-interactively with AI/MCP env.
        if ai_env_marker {
            return Some(fallback_label(ancestors, "ai-env"));
        }
        // Strict anti-masquerade mode: gate every non-interactive command regardless of process name.
        if mode == ShieldMode::NonTty {
            return Some(fallback_label(ancestors, "non-tty"));
        }
    }

    if mode == ShieldMode::All || forced {
        return Some(fallback_label(ancestors, "shield"));
    }
    None
}

fn fallback_label(ancestors: &[Ancestor], default: &str) -> String {
    ancestors
        .iter()
        .map(|a| a.name.to_ascii_lowercase())
        .find(|n| !matches!(n.as_str(), "sh" | "bash" | "zsh" | "dash" | "fish" | "env"))
        .filter(|n| !n.is_empty())
        .unwrap_or_else(|| default.to_string())
}

fn extract_external_agent_name(path_lower: &str) -> Option<String> {
    let idx = path_lower.find("/external_agents/")?;
    let rest = &path_lower[idx + "/external_agents/".len()..];
    let seg = rest
        .split('/')
        .find(|s| !s.is_empty() && *s != "registry")?;
    let cleaned = seg
        .strip_suffix("-acp")
        .or_else(|| seg.strip_suffix("-cli"))
        .unwrap_or(seg);
    if cleaned.is_empty() {
        None
    } else {
        Some(cleaned.chars().take(20).collect())
    }
}

fn matches_token(name: &str, needle: &str) -> bool {
    name == needle
        || name.starts_with(&format!("{needle}-"))
        || name.starts_with(&format!("{needle}_"))
        || name.ends_with(&format!("-{needle}"))
        || name.contains(&format!("{needle}-cli"))
}

fn path_segment_matches(path: &str, needle: &str) -> bool {
    path.split('/').any(|seg| matches_token(seg, needle))
}

#[cfg(unix)]
pub fn is_stdin_tty() -> bool {
    extern "C" {
        fn isatty(fd: i32) -> i32;
    }
    unsafe { isatty(0) == 1 }
}

#[cfg(not(unix))]
pub fn is_stdin_tty() -> bool {
    false
}

/// Walk up to `max_depth` parent processes starting from our immediate parent (`ppid`).
#[cfg(target_os = "macos")]
pub fn ancestry(max_depth: usize) -> Vec<Ancestor> {
    use std::ffi::c_void;

    const PROC_PIDTBSDINFO: i32 = 3;
    const BSDINFO_SIZE: i32 = 136;
    const PATH_MAX_LEN: u32 = 4096;

    extern "C" {
        fn getppid() -> i32;
        fn proc_pidinfo(
            pid: i32,
            flavor: i32,
            arg: u64,
            buffer: *mut c_void,
            buffersize: i32,
        ) -> i32;
        fn proc_pidpath(pid: i32, buffer: *mut c_void, buffersize: u32) -> i32;
    }

    let mut out = Vec::new();
    let mut pid = unsafe { getppid() };
    for _ in 0..max_depth {
        if pid <= 1 {
            break;
        }
        let mut bsd = [0u8; 256];
        let n = unsafe {
            proc_pidinfo(
                pid,
                PROC_PIDTBSDINFO,
                0,
                bsd.as_mut_ptr() as *mut c_void,
                BSDINFO_SIZE,
            )
        };
        if n < 20 {
            break;
        }
        let ppid = u32::from_ne_bytes([bsd[16], bsd[17], bsd[18], bsd[19]]) as i32;

        let mut pbuf = [0u8; PATH_MAX_LEN as usize];
        let plen = unsafe { proc_pidpath(pid, pbuf.as_mut_ptr() as *mut c_void, PATH_MAX_LEN) };
        let path = if plen > 0 {
            String::from_utf8_lossy(&pbuf[..plen as usize]).into_owned()
        } else {
            String::new()
        };
        let name = Path::new(&path)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_string();

        out.push(Ancestor {
            pid: pid as u32,
            path,
            name,
        });
        if ppid <= 1 || ppid == pid {
            break;
        }
        pid = ppid;
    }
    out
}

#[cfg(target_os = "linux")]
pub fn ancestry(max_depth: usize) -> Vec<Ancestor> {
    use std::fs;

    let mut out = Vec::new();
    let mut pid = read_linux_ppid(std::process::id()).unwrap_or(0);
    for _ in 0..max_depth {
        if pid <= 1 {
            break;
        }
        let path = fs::read_link(format!("/proc/{pid}/exe"))
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default();
        let name = fs::read_to_string(format!("/proc/{pid}/comm"))
            .map(|s| s.trim().to_string())
            .ok()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| {
                Path::new(&path)
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("")
                    .to_string()
            });
        out.push(Ancestor { pid, path, name });
        let next = read_linux_ppid(pid).unwrap_or(0);
        if next <= 1 || next == pid {
            break;
        }
        pid = next;
    }
    out
}

#[cfg(target_os = "linux")]
fn read_linux_ppid(pid: u32) -> Option<u32> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let rparen = stat.rfind(')')?;
    let fields: Vec<&str> = stat[rparen + 1..].split_whitespace().collect();
    fields.get(1)?.parse::<u32>().ok()
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
pub fn ancestry(_max_depth: usize) -> Vec<Ancestor> {
    Vec::new()
}

/// Read current process RSS in KiB without spawning subprocesses (`ps`).
#[cfg(target_os = "macos")]
pub fn current_rss_kb() -> Option<u64> {
    use std::ffi::c_void;

    const PROC_PIDTASKINFO: i32 = 4;
    const TASKINFO_SIZE: i32 = 96;

    extern "C" {
        fn getpid() -> i32;
        fn proc_pidinfo(
            pid: i32,
            flavor: i32,
            arg: u64,
            buffer: *mut c_void,
            buffersize: i32,
        ) -> i32;
    }

    let mut buf = [0u8; 128];
    let n = unsafe {
        proc_pidinfo(
            getpid(),
            PROC_PIDTASKINFO,
            0,
            buf.as_mut_ptr() as *mut c_void,
            TASKINFO_SIZE,
        )
    };
    if n < 16 {
        return None;
    }
    // `proc_taskinfo.pti_resident_size` sits at byte offset 8 (u64 bytes).
    let bytes = u64::from_ne_bytes([
        buf[8], buf[9], buf[10], buf[11], buf[12], buf[13], buf[14], buf[15],
    ]);
    Some(bytes / 1024)
}

#[cfg(target_os = "linux")]
pub fn current_rss_kb() -> Option<u64> {
    let statm = std::fs::read_to_string("/proc/self/statm").ok()?;
    let pages: u64 = statm.split_whitespace().nth(1)?.parse().ok()?;
    Some(pages * 4)
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
pub fn current_rss_kb() -> Option<u64> {
    None
}

/// Scan `PATH` for distinct executable copies of `bin_name` (detects stale binary shadowing).
pub fn find_path_binaries(bin_name: &str) -> Vec<std::path::PathBuf> {
    let Some(path_var) = std::env::var_os("PATH") else {
        return Vec::new();
    };
    let mut seen_canon = Vec::new();
    let mut found = Vec::new();
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(bin_name);
        if !candidate.is_file() {
            continue;
        }
        let canon = std::fs::canonicalize(&candidate).unwrap_or_else(|_| candidate.clone());
        if !seen_canon.contains(&canon) {
            seen_canon.push(canon);
            found.push(candidate);
        }
    }
    found
}

/// Return `(detail, fix)` when multiple distinct `agent-gate` binaries exist on `PATH`.
pub fn binary_shadow_warning() -> Option<(String, String)> {
    let bin_name = if cfg!(windows) {
        "agent-gate.exe"
    } else {
        "agent-gate"
    };
    let bins = find_path_binaries(bin_name);
    if bins.len() <= 1 {
        return None;
    }
    let list: Vec<String> = bins.iter().map(|p| p.display().to_string()).collect();
    Some((
        format!(
            "{} distinct `{bin_name}` binaries on PATH: {}",
            bins.len(),
            list.join(", ")
        ),
        format!(
            "remove stale copy so only {} remains on PATH",
            bins[0].display()
        ),
    ))
}

/// True if `cmd_name` is a POSIX shell invoked strictly to run `agent-gate ... hook`
/// (with zero shell metacharacters so piggybacked commands can never bypass shield).
pub fn is_self_hook_shell_command(cmd_name: &str, args: &[std::ffi::OsString]) -> bool {
    if !matches!(cmd_name, "sh" | "bash" | "zsh" | "dash") || args.len() != 2 {
        return false;
    }
    if args[0] != "-c" {
        return false;
    }
    let script = args[1].to_string_lossy();
    let trimmed = script.trim();
    if trimmed.contains([';', '|', '&', '`', '\n', '\r', '>', '<']) || trimmed.contains("$(") {
        return false;
    }
    let tokens: Vec<&str> = trimmed.split_whitespace().collect();
    if tokens.last() != Some(&"hook") {
        return false;
    }
    let cmd_idx = tokens
        .iter()
        .position(|t| !t.contains('=') || t.starts_with('-'))
        .unwrap_or(0);
    let Some(bin) = tokens.get(cmd_idx) else {
        return false;
    };
    let bin_clean = bin.trim_matches(['\'', '"']);
    bin_clean == "agent-gate" || bin_clean.ends_with("/agent-gate")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn anc(name: &str, path: &str) -> Ancestor {
        Ancestor {
            pid: 100,
            name: name.to_string(),
            path: path.to_string(),
        }
    }

    #[test]
    fn classifies_antigravity_in_zed_as_ai_while_human_in_zed_terminal_passes_through() {
        let agy_in_zed = vec![
            anc(
                "antigravity",
                "/Users/dev/Library/Application Support/Zed/external_agents/registry/antigravity-acp/v1/antigravity",
            ),
            anc("zed", "/Applications/Zed.app/Contents/MacOS/zed"),
        ];
        assert_eq!(
            classify_caller_with_signals(&agy_in_zed, true, None, false, ShieldMode::Auto, false)
                .as_deref(),
            Some("antigravity")
        );

        let human_in_zed = vec![
            anc("zsh", "/bin/zsh"),
            anc("zed", "/Applications/Zed.app/Contents/MacOS/zed"),
        ];
        assert_eq!(
            classify_caller_with_signals(&human_in_zed, true, None, false, ShieldMode::Auto, false),
            None
        );

        // Non-TTY background tool from Cursor/Zed is still caught.
        let bg_cursor = vec![
            anc("sh", "/bin/sh"),
            anc("Cursor", "/Applications/Cursor.app/Contents/MacOS/Cursor"),
        ];
        assert_eq!(
            classify_caller_with_signals(&bg_cursor, false, None, false, ShieldMode::Auto, false)
                .as_deref(),
            Some("cursor")
        );
    }

    #[test]
    fn classifies_future_external_agent_and_codex_without_hardcoding() {
        let future = vec![anc(
            "agent-bin",
            "/home/dev/.local/share/zed/external_agents/future-bot-acp/v2/agent-bin",
        )];
        assert_eq!(
            classify_caller_with_signals(&future, true, None, false, ShieldMode::Auto, false)
                .as_deref(),
            Some("future-bot")
        );

        let codex = vec![anc("codex", "/opt/homebrew/bin/codex")];
        assert_eq!(
            classify_caller_with_signals(&codex, true, None, false, ShieldMode::Auto, false)
                .as_deref(),
            Some("codex")
        );

        let human_term = vec![
            anc("zsh", "/bin/zsh"),
            anc(
                "Terminal",
                "/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal",
            ),
        ];
        assert_eq!(
            classify_caller_with_signals(&human_term, true, None, true, ShieldMode::Auto, false),
            None
        );
    }

    #[test]
    fn behavioral_signals_catch_masquerading_and_unknown_ai_binaries() {
        let disguised = vec![
            anc("sh", "/bin/sh"),
            anc("totally-normal-helper", "/tmp/totally-normal-helper"),
        ];
        // Unknown/masquerading process with AI/MCP env in non-TTY is caught in default `auto` mode.
        assert_eq!(
            classify_caller_with_signals(&disguised, false, None, true, ShieldMode::Auto, false)
                .as_deref(),
            Some("totally-normal-helper")
        );
        // Even with zero AI env vars, `non-tty` mode catches any masquerading non-interactive process.
        assert_eq!(
            classify_caller_with_signals(&disguised, false, None, false, ShieldMode::NonTty, false)
                .as_deref(),
            Some("totally-normal-helper")
        );
        // Human interactive TTY still passes fast under `non-tty` mode.
        let human = vec![
            anc("zsh", "/bin/zsh"),
            anc("iTerm2", "/Applications/iTerm.app/iTerm2"),
        ];
        assert_eq!(
            classify_caller_with_signals(&human, true, None, false, ShieldMode::NonTty, false),
            None
        );
        // `all` mode gates even interactive TTY invocations.
        assert_eq!(
            classify_caller_with_signals(&human, true, None, false, ShieldMode::All, false)
                .as_deref(),
            Some("iterm2")
        );
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn native_ancestry_resolves_parent_without_spawning_ps() {
        let chain = ancestry(6);
        assert!(!chain.is_empty(), "expected at least one ancestor process");
        assert!(chain.iter().all(|a| a.pid > 1));
        assert!(current_rss_kb().is_some_and(|kb| kb > 0));
    }

    #[test]
    fn self_hook_shell_exemption_allows_clean_hook_and_rejects_piggyback() {
        let os = |s: &str| std::ffi::OsString::from(s);
        assert!(is_self_hook_shell_command(
            "sh",
            &[
                os("-c"),
                os("agent-gate --policy /Users/dev/.config/agent-gate.yaml hook")
            ]
        ));
        assert!(is_self_hook_shell_command(
            "bash",
            &[
                os("-c"),
                os("AGENT_GATE_AGENT=codex /usr/local/bin/agent-gate --policy /p.yaml hook")
            ]
        ));
        // Piggybacked shell metacharacters must NEVER be exempted.
        assert!(!is_self_hook_shell_command(
            "sh",
            &[os("-c"), os("agent-gate --policy /p.yaml hook && rm -rf /")]
        ));
        assert!(!is_self_hook_shell_command(
            "sh",
            &[os("-c"), os("agent-gate --policy /p.yaml hook; whoami")]
        ));
    }
}
