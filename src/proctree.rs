//! Zero-spawn native parent process-tree inspection for vendor-agnostic AI attribution.
//!
//! Uses macOS `libSystem` (`proc_pidinfo` + `proc_pidpath`) and Linux `/proc/<pid>` directly
//! without spawning `/bin/ps` (< 0.1 ms), allowing `agent-gate shield` to distinguish human
//! interactive terminal commands from AI agent tool invocations across any vendor.

use std::path::Path;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ancestor {
    pub pid: u32,
    pub path: String,
    pub name: String,
}

/// Standalone AI agent executables/path segments that ALWAYS trigger shield enforcement,
/// even when the agent spawns a pseudo-terminal (PTY).
const AI_PROCESS_PATTERNS: &[(&str, &str)] = &[
    ("antigravity", "antigravity"),
    ("agy", "antigravity"),
    ("codex", "codex"),
    ("claude", "claude"),
    ("gemini", "gemini"),
    ("aider", "aider"),
    ("opencode", "opencode"),
    ("cline", "cline"),
    ("goose", "goose"),
    ("kiro", "kiro"),
    ("trae", "trae"),
    ("roo-code", "roo"),
    ("ollama", "ollama"),
    ("lmstudio", "lmstudio"),
    ("copilot-agent", "copilot"),
    ("mcp-server", "mcp-agent"),
    ("agent-gate", "agent-gate"),
];

/// IDE hosts that only count as AI callers when stdin is NOT an interactive human TTY,
/// so humans typing inside Zed/Cursor/Windsurf integrated terminals pass through freely.
const IDE_HOST_PATTERNS: &[(&str, &str)] = &[
    ("cursor", "cursor"),
    ("windsurf", "windsurf"),
    ("zed", "zed"),
];

/// Detect whether the current process was spawned by an AI agent.
/// Returns `Some(agent_label)` for AI callers or `None` for normal human terminal commands.
pub fn detect_ai_caller() -> Option<String> {
    let env_agent = std::env::var("AGENT_GATE_AGENT").ok();
    let forced = std::env::var("AGENT_GATE_SHIELD_FORCE")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);
    let ancestors = ancestry(10);
    classify_caller(&ancestors, is_stdin_tty(), env_agent.as_deref(), forced)
}

/// Pure classifier separated from OS syscalls for deterministic cross-platform testing.
pub fn classify_caller(
    ancestors: &[Ancestor],
    stdin_tty: bool,
    env_agent: Option<&str>,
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
    }

    if forced {
        return Some("shield".to_string());
    }
    None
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
            classify_caller(&agy_in_zed, true, None, false).as_deref(),
            Some("antigravity")
        );

        let human_in_zed = vec![
            anc("zsh", "/bin/zsh"),
            anc("zed", "/Applications/Zed.app/Contents/MacOS/zed"),
        ];
        assert_eq!(classify_caller(&human_in_zed, true, None, false), None);

        // Non-TTY background tool from Cursor/Zed is still caught.
        let bg_cursor = vec![
            anc("sh", "/bin/sh"),
            anc("Cursor", "/Applications/Cursor.app/Contents/MacOS/Cursor"),
        ];
        assert_eq!(
            classify_caller(&bg_cursor, false, None, false).as_deref(),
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
            classify_caller(&future, true, None, false).as_deref(),
            Some("future-bot")
        );

        let codex = vec![anc("codex", "/opt/homebrew/bin/codex")];
        assert_eq!(
            classify_caller(&codex, true, None, false).as_deref(),
            Some("codex")
        );

        let human_term = vec![
            anc("zsh", "/bin/zsh"),
            anc(
                "Terminal",
                "/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal",
            ),
        ];
        assert_eq!(classify_caller(&human_term, true, None, false), None);
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn native_ancestry_resolves_parent_without_spawning_ps() {
        let chain = ancestry(6);
        assert!(!chain.is_empty(), "expected at least one ancestor process");
        assert!(chain.iter().all(|a| a.pid > 1));
    }
}
