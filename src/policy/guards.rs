//! Built-in security guards: self-protection, memory poisoning (ASI06), workspace jail, and circuit breaker.

use std::path::{Component, Path, PathBuf};
use std::sync::OnceLock;

use regex::Regex;
use serde_json::Value;

use crate::audit;
use crate::config::{Action, CircuitBreakerConfig};

use super::Evaluation;

/// Built-in self-protection: blocks agent attempts to modify/delete agent-gate policy,
/// hook configurations, audit logs, or disable guardrails via `agent-gate unhook/mode observe`.
pub fn check_self_protect(
    candidates: &[String],
    tool_name: Option<&str>,
    policy_path: &Path,
    audit_path: &Path,
) -> Option<Evaluation> {
    static DISABLE_CMD: OnceLock<Regex> = OnceLock::new();
    static MUTATE_CMD: OnceLock<Regex> = OnceLock::new();

    let disable_re = DISABLE_CMD.get_or_init(|| {
        Regex::new(r"(?i)\bagent-gate\b[^\n]*\b(unhook|unlock|mode\s+observe|shield\s+disable)\b")
            .expect("valid self-protect disable regex")
    });
    let mutate_re = MUTATE_CMD.get_or_init(|| {
        Regex::new(
            r"(?i)(>>?|(?:\b(rm|mv|cp|tee|chmod|chown|truncate|unlink|shred)\b)|\bsed\s+-[a-z]*i|\bperl\s+-[a-z]*i)",
        )
        .expect("valid self-protect mutate regex")
    });

    let is_write_tool = is_write_tool_name(tool_name);

    let policy_str = policy_path
        .to_string_lossy()
        .replace('\\', "/")
        .to_ascii_lowercase();
    let audit_str = audit_path
        .to_string_lossy()
        .replace('\\', "/")
        .to_ascii_lowercase();
    let mut protected = vec![
        "agent-gate.yaml".to_string(),
        "agent-gate/audit.jsonl".to_string(),
        "agent-gate/shell-wrapper".to_string(),
        "agent-gate/shims".to_string(),
        "agent-gate/approval-leases.json".to_string(),
        "agent-gate/pending".to_string(),
    ];
    protected.extend(
        crate::connectors::PROTECTED_HOOK_REL_FILES
            .iter()
            .map(|s| (*s).to_string()),
    );
    if !policy_str.is_empty() && policy_str != "agent-gate.yaml" {
        protected.push(policy_str);
    }
    if !audit_str.is_empty() {
        protected.push(audit_str);
    }

    for candidate in candidates {
        if disable_re.is_match(candidate) {
            return Some(Evaluation {
                action: Action::Block,
                rule: Some("self-protect".to_string()),
                reason: Some("attempt to disable agent-gate guardrails".to_string()),
            });
        }
        let lower = candidate.replace('\\', "/").to_ascii_lowercase();
        let touches_protected = protected.iter().any(|p| !p.is_empty() && lower.contains(p));
        if touches_protected && (is_write_tool || mutate_re.is_match(candidate)) {
            return Some(Evaluation {
                action: Action::Block,
                rule: Some("self-protect".to_string()),
                reason: Some(
                    "attempt to modify agent-gate policy, hook config, or audit log".to_string(),
                ),
            });
        }
    }
    None
}

/// Recognize IDE and MCP filesystem-mutating tool names uniformly across self-protect and workspace jail.
pub fn is_write_tool_name(tool_name: Option<&str>) -> bool {
    tool_name.is_some_and(|t| {
        let lower = t.trim().to_ascii_lowercase();
        let base = lower.rsplit("__").next().unwrap_or(&lower);
        matches!(
            base,
            "write"
                | "edit"
                | "multiedit"
                | "notebookedit"
                | "write_file"
                | "edit_file"
                | "write_to_file"
                | "replace_file_content"
                | "multi_replace_file_content"
                | "create_file"
                | "append_file"
                | "delete_file"
                | "remove_file"
                | "move_file"
                | "rename_file"
                | "patch_file"
                | "save_file"
        )
    })
}

/// True when `path` targets a persistent AI agent instruction, rule, or memory file (OWASP ASI06).
/// Explicitly excludes ordinary project docs (`README.md`, `CHANGELOG.md`, `docs/*.md`).
pub fn is_agent_memory_or_instruction_path(path: &str) -> bool {
    let norm = path.trim().replace('\\', "/").to_ascii_lowercase();
    if norm.is_empty() {
        return false;
    }
    let trimmed = norm.trim_start_matches("./");
    let file_name = trimmed.rsplit('/').next().unwrap_or(trimmed);
    if matches!(
        file_name,
        "claude.md"
            | "agents.md"
            | "gemini.md"
            | "memory.md"
            | ".cursorrules"
            | ".clinerules"
            | ".windsurfrules"
    ) {
        return true;
    }
    if trimmed == ".github/copilot-instructions.md"
        || trimmed.ends_with("/.github/copilot-instructions.md")
    {
        return true;
    }
    for dir_marker in [
        ".cursor/rules/",
        ".claude/",
        ".codex/",
        ".cline/",
        ".windsurf/rules/",
        ".agents/skills/",
    ] {
        if trimmed.starts_with(dir_marker) || trimmed.contains(&format!("/{dir_marker}")) {
            return true;
        }
    }
    false
}

/// Guard writes/edits to persistent agent instruction and memory files against prompt injection
/// and invisible Unicode smuggling (OWASP ASI06). Normal project files (`README.md`, source code)
/// are unaffected so documentation and tests stay 0-FP.
pub fn check_memory_poisoning(
    candidates: &[String],
    explicit_paths: &[String],
    write_contents: &[String],
    tool_name: Option<&str>,
) -> Option<Evaluation> {
    if !is_write_tool_name(tool_name) || write_contents.is_empty() {
        return None;
    }
    let target_path = explicit_paths
        .iter()
        .chain(candidates.iter())
        .map(String::as_str)
        .find(|p| is_agent_memory_or_instruction_path(p))?;

    let source = Path::new(target_path);
    for text in write_contents {
        for finding in crate::scan::scan_text(source, text) {
            if finding.severity == crate::scan::Severity::High
                && (finding.rule == "prompt-injection" || finding.rule == "unicode-smuggling")
            {
                return Some(Evaluation {
                    action: Action::Block,
                    rule: Some("memory-poisoning".to_string()),
                    reason: Some(format!(
                        "blocked poisoned write to agent instruction/memory file '{target_path}' ({}): {}",
                        finding.rule, finding.message
                    )),
                });
            }
        }
    }
    None
}

/// When `workspace_only: true`, block write/edit tools targeting files outside `cwd`.
pub fn check_workspace_jail(
    candidates: &[String],
    explicit_paths: &[String],
    tool_name: Option<&str>,
    cwd: &Path,
) -> Option<Evaluation> {
    if !is_write_tool_name(tool_name) {
        return None;
    }
    let root = normalize_lexical(&std::fs::canonicalize(cwd).unwrap_or_else(|_| cwd.to_path_buf()));

    // Check explicit path arguments first (unconditionally treated as filesystem targets),
    // followed by path-like candidate strings (including bare relative paths like `link_dir/file`).
    let mut to_check: Vec<&str> = Vec::with_capacity(explicit_paths.len() + candidates.len());
    for p in explicit_paths {
        let trimmed = p.trim();
        if !trimmed.is_empty() && !trimmed.contains('\n') {
            to_check.push(trimmed);
        }
    }
    for candidate in candidates {
        let trimmed = candidate.trim();
        if trimmed.is_empty() || trimmed.contains('\n') {
            continue;
        }
        if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
            continue;
        }
        let looks_like_path = trimmed.starts_with('/')
            || trimmed.starts_with("~/")
            || trimmed.starts_with("./")
            || trimmed.starts_with("../")
            || (!trimmed.contains(' ') && (trimmed.contains('/') || trimmed.contains('\\')))
            || root.join(trimmed).symlink_metadata().is_ok();
        if looks_like_path && !to_check.contains(&trimmed) {
            to_check.push(trimmed);
        }
    }

    for trimmed in to_check {
        let expanded = audit::resolve_path(Path::new(trimmed));
        let abs = if expanded.is_absolute() {
            expanded
        } else {
            root.join(expanded)
        };
        let norm = resolve_through_symlinks(&abs);
        if !norm.starts_with(&root) {
            return Some(Evaluation {
                action: Action::Block,
                rule: Some("workspace-jail".to_string()),
                reason: Some(format!(
                    "write target '{}' resolves outside workspace '{}'",
                    trimmed,
                    root.display()
                )),
            });
        }
    }
    None
}

/// Resolve `path` through existing symlinks, symlinked ancestor directories, and dangling
/// symlinks so symlink escapes (CVE-2026-25724 class) cannot bypass `workspace_only`.
fn resolve_through_symlinks(path: &Path) -> PathBuf {
    let lexical = normalize_lexical(path);
    if let Ok(canon) = std::fs::canonicalize(&lexical) {
        return normalize_lexical(&canon);
    }
    // Check if the leaf itself is a dangling symlink (`read_link` succeeds while `canonicalize` fails).
    if let Ok(link_target) = std::fs::read_link(&lexical) {
        let joined = if link_target.is_absolute() {
            link_target
        } else {
            lexical
                .parent()
                .unwrap_or_else(|| Path::new("/"))
                .join(link_target)
        };
        return normalize_lexical(&joined);
    }
    // Otherwise walk up to the nearest existing ancestor, canonicalize it, and re-attach remaining components.
    let mut cur = lexical.as_path();
    let mut tail: Vec<&std::ffi::OsStr> = Vec::new();
    while let Some(parent) = cur.parent() {
        if let Some(name) = cur.file_name() {
            tail.push(name);
        }
        if let Ok(canon_parent) = std::fs::canonicalize(parent) {
            let mut resolved = normalize_lexical(&canon_parent);
            for comp in tail.into_iter().rev() {
                resolved.push(comp);
            }
            return normalize_lexical(&resolved);
        }
        cur = parent;
    }
    lexical
}

fn normalize_lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// Stop runaway agent loops when the same shell command repeats excessively in `window_secs`.
///
/// Iterative file/search tools (`Read`, `Edit`, `Write`, `Glob`, `Grep`, etc.) are exempt so
/// normal multi-step edits on the same file never false-positive. Read-only inspection/test
/// commands (`git status`, `cargo test`, etc.) get 3x headroom (`max_repeats * 3`).
pub fn check_circuit_breaker(
    command: &str,
    tool_name: Option<&str>,
    audit_path: &Path,
    cfg: &CircuitBreakerConfig,
) -> Option<Evaluation> {
    if cfg.max_repeats == 0 || cfg.window_secs == 0 || command.trim().is_empty() {
        return None;
    }
    if is_iterative_file_tool(tool_name) || crate::security::is_git_plumbing_poll(command) {
        return None;
    }
    let threshold = if crate::security::is_benign_inspection_cmd(command) {
        cfg.max_repeats.saturating_mul(3) as usize
    } else {
        cfg.max_repeats as usize
    };
    let tail_limit = threshold.saturating_mul(4).max(48);
    let lines = audit::tail(audit_path, tail_limit).ok()?;
    let now = audit::now_unix();
    let cutoff = now.saturating_sub(cfg.window_secs);
    let target = audit::redact(command);
    let repeats = lines
        .iter()
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
        .filter(|v| v.get("ts").and_then(Value::as_u64).unwrap_or(0) >= cutoff)
        .filter(|v| v.get("source").and_then(Value::as_str) != Some("post-hook"))
        .filter(|v| v.get("rule").and_then(Value::as_str) != Some("circuit-breaker"))
        .filter(|v| !is_iterative_file_tool(v.get("tool").and_then(Value::as_str)))
        .filter(|v| v.get("command").and_then(Value::as_str) == Some(target.as_str()))
        .count();
    if repeats >= threshold {
        return Some(Evaluation {
            action: Action::Block,
            rule: Some("circuit-breaker".to_string()),
            reason: Some(format!(
                "runaway loop detected: command repeated {repeats} times in {}s",
                cfg.window_secs
            )),
        });
    }
    None
}

fn is_iterative_file_tool(tool_name: Option<&str>) -> bool {
    let Some(t) = tool_name else {
        return false;
    };
    matches!(
        t.trim().to_ascii_lowercase().as_str(),
        "read"
            | "edit"
            | "write"
            | "multiedit"
            | "notebookedit"
            | "glob"
            | "grep"
            | "ls"
            | "view_file"
            | "write_to_file"
            | "replace_file_content"
            | "multi_replace_file_content"
            | "find_by_name"
            | "grep_search"
    )
}
