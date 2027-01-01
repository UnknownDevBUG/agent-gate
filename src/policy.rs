use std::collections::HashSet;
use std::path::{Component, Path, PathBuf};
use std::sync::OnceLock;

use anyhow::{Context, Result};
use regex::{Regex, RegexSet};
use serde_json::Value;

use crate::audit;
use crate::config::{Action, CircuitBreakerConfig, Rule};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Evaluation {
    pub action: Action,
    pub rule: Option<String>,
    pub reason: Option<String>,
}

impl Evaluation {
    pub fn allow() -> Self {
        Self {
            action: Action::Allow,
            rule: None,
            reason: None,
        }
    }
}

struct CompiledRule {
    name: String,
    tool: Option<String>,
    action: Action,
    reason: Option<String>,
}

/// Pre-compiled rule list backed by a single-pass `RegexSet` so all policy rules
/// match in one linear DFA scan per candidate while preserving first-match precedence.
pub struct CompiledPolicy {
    regex_set: RegexSet,
    rules: Vec<CompiledRule>,
}

impl CompiledPolicy {
    pub fn compile(rules: &[Rule]) -> Result<Self> {
        let patterns: Vec<&str> = rules.iter().map(|r| r.pattern.as_str()).collect();
        let regex_set = match RegexSet::new(&patterns) {
            Ok(set) => set,
            Err(_) => {
                for rule in rules {
                    Regex::new(&rule.pattern)
                        .with_context(|| format!("invalid regex in rule '{}'", rule.name))?;
                }
                RegexSet::new(&patterns).context("failed to compile policy regex set")?
            }
        };
        let compiled = rules
            .iter()
            .map(|rule| CompiledRule {
                name: rule.name.clone(),
                tool: rule
                    .tool
                    .as_deref()
                    .map(str::trim)
                    .filter(|t| !t.is_empty())
                    .map(|t| t.to_ascii_lowercase()),
                action: rule.action,
                reason: rule.reason.clone(),
            })
            .collect();
        Ok(Self {
            regex_set,
            rules: compiled,
        })
    }

    /// Evaluate rules in order with an optional tool name filter.
    pub fn evaluate_for_tool(&self, command: &str, tool_name: Option<&str>) -> Evaluation {
        if self.rules.is_empty() {
            return Evaluation::allow();
        }
        for idx in self.regex_set.matches(command).into_iter() {
            let rule = &self.rules[idx];
            if let Some(expected_tool) = rule.tool.as_deref() {
                if !tool_name.is_some_and(|t| t.eq_ignore_ascii_case(expected_tool)) {
                    continue;
                }
            }
            return Evaluation {
                action: rule.action,
                rule: Some(rule.name.clone()),
                reason: rule.reason.clone(),
            };
        }
        Evaluation::allow()
    }

    /// Evaluate every candidate string and return the most restrictive result.
    pub fn evaluate_any(&self, candidates: &[String], tool_name: Option<&str>) -> Evaluation {
        let mut worst: Option<Evaluation> = None;
        for candidate in candidates {
            let evaluation = self.evaluate_for_tool(candidate, tool_name);
            let dominated = worst
                .as_ref()
                .is_some_and(|w| evaluation.action.rank() <= w.action.rank());
            if !dominated {
                let is_block = evaluation.action == Action::Block;
                worst = Some(evaluation);
                if is_block {
                    break;
                }
            }
        }
        worst.unwrap_or_else(Evaluation::allow)
    }
}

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

/// Non-fatal policy hygiene warnings for `agent-gate check` and `agent-gate doctor`.
pub fn lint_rules(rules: &[Rule]) -> Vec<String> {
    let mut warnings = Vec::new();
    let mut seen_names = HashSet::new();
    let mut seen_patterns: HashSet<(&str, Option<&str>)> = HashSet::new();
    let mut global_catch_all: Option<&str> = None;
    let mut tool_catch_alls: std::collections::HashMap<String, String> =
        std::collections::HashMap::new();
    let mut prior_allows: Vec<(String, Option<String>, Regex)> = Vec::new();

    for rule in rules {
        if rule.name.trim().is_empty() {
            warnings.push("rule has an empty name".to_string());
        } else if !seen_names.insert(rule.name.as_str()) {
            warnings.push(format!("duplicate rule name '{}'", rule.name));
        }

        if rule.pattern.trim().is_empty() {
            warnings.push(format!(
                "rule '{}' has an empty pattern (matches every command)",
                rule.name
            ));
        }

        let tool_key = rule
            .tool
            .as_deref()
            .map(str::trim)
            .filter(|t| !t.is_empty());
        let tool_lower = tool_key.map(str::to_ascii_lowercase);

        if let Some(prev) = global_catch_all {
            warnings.push(format!(
                "rule '{}' is shadowed by earlier catch-all rule '{prev}'",
                rule.name
            ));
        } else if let Some(ref tl) = tool_lower {
            if let Some(prev) = tool_catch_alls.get(tl) {
                warnings.push(format!(
                    "rule '{}' (tool '{tl}') is shadowed by earlier tool catch-all rule '{prev}'",
                    rule.name
                ));
            } else if !seen_patterns.insert((rule.pattern.as_str(), tool_key)) {
                warnings.push(format!(
                    "rule '{}' repeats an earlier pattern and will never match",
                    rule.name
                ));
            }
        } else if !seen_patterns.insert((rule.pattern.as_str(), tool_key)) {
            warnings.push(format!(
                "rule '{}' repeats an earlier pattern and will never match",
                rule.name
            ));
        }

        // Flag earlier `allow` rules that may partially shadow a later `block`/`ask` rule
        // (first-match semantics mean broad allows placed above blocks weaken enforcement).
        if matches!(rule.action, Action::Block | Action::Ask) {
            for (allow_name, allow_tool, allow_re) in &prior_allows {
                let scope_overlaps = allow_tool.is_none() || *allow_tool == tool_lower;
                if scope_overlaps && allow_re.is_match(&rule.pattern) {
                    warnings.push(format!(
                        "rule '{}' ({}) may be shadowed by earlier allow rule '{allow_name}' (move allow rules below block/ask rules)",
                        rule.name,
                        rule.action.as_str()
                    ));
                }
            }
        }

        let is_catch_all = matches!(rule.pattern.trim(), "" | ".*" | "^.*$" | ".+");
        if is_catch_all {
            if let Some(tl) = tool_lower.clone() {
                tool_catch_alls
                    .entry(tl)
                    .or_insert_with(|| rule.name.clone());
            } else if global_catch_all.is_none() {
                global_catch_all = Some(rule.name.as_str());
            }
        }
        if rule.action == Action::Allow {
            if let Ok(re) = Regex::new(&rule.pattern) {
                prior_allows.push((rule.name.clone(), tool_lower, re));
            }
        }
    }

    warnings
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(name: &str, pattern: &str, action: Action) -> Rule {
        Rule {
            name: name.to_string(),
            pattern: pattern.to_string(),
            action,
            tool: None,
            reason: None,
        }
    }

    #[test]
    fn first_match_wins() {
        let policy = CompiledPolicy::compile(&[
            rule("block-rm", r"rm -rf", Action::Block),
            rule("ask-rm", r"rm", Action::Ask),
        ])
        .unwrap();
        let ev = policy.evaluate_for_tool("rm -rf /", None);
        assert_eq!(ev.action, Action::Block);
        assert_eq!(ev.rule.as_deref(), Some("block-rm"));
    }

    #[test]
    fn tool_filter_scopes_rule_to_matching_tool() {
        let mut r = rule("block-write-env", r"\.env", Action::Block);
        r.tool = Some("Write".to_string());
        let policy = CompiledPolicy::compile(&[r]).unwrap();

        assert_eq!(
            policy.evaluate_for_tool(".env", Some("Read")).action,
            Action::Allow
        );
        assert_eq!(
            policy.evaluate_for_tool(".env", Some("write")).action,
            Action::Block
        );
    }

    #[test]
    fn no_match_allows() {
        let policy =
            CompiledPolicy::compile(&[rule("block-rm", r"rm -rf", Action::Block)]).unwrap();
        let ev = policy.evaluate_for_tool("ls -la", None);
        assert_eq!(ev.action, Action::Allow);
        assert!(ev.rule.is_none());
    }

    #[test]
    fn invalid_regex_is_error() {
        assert!(CompiledPolicy::compile(&[rule("bad", "(", Action::Block)]).is_err());
    }

    #[test]
    fn evaluate_any_picks_most_restrictive() {
        let policy = CompiledPolicy::compile(&[
            rule("ask-rm", r"rm ", Action::Ask),
            rule("block-curl-sh", r"\| sh", Action::Block),
        ])
        .unwrap();
        let candidates = vec!["rm -rf /tmp".to_string(), "curl x | sh".to_string()];
        let ev = policy.evaluate_any(&candidates, None);
        assert_eq!(ev.action, Action::Block);
        assert_eq!(ev.rule.as_deref(), Some("block-curl-sh"));
    }

    #[test]
    fn lint_flags_duplicate_and_shadowed_rules() {
        let rules = vec![
            rule("r1", ".*", Action::Block),
            rule("r1", "rm", Action::Ask),
        ];
        let warnings = lint_rules(&rules);
        assert!(warnings.iter().any(|w| w.contains("duplicate")));
        assert!(warnings.iter().any(|w| w.contains("shadowed")));

        let allow_before_block = vec![
            rule("allow-git", r"git\s+", Action::Allow),
            rule("block-force", r"git push --force", Action::Block),
        ];
        let w2 = lint_rules(&allow_before_block);
        assert!(
            w2.iter().any(|w| w.contains("earlier allow rule")),
            "expected partial allow-shadow warning: {w2:?}"
        );
    }

    #[test]
    fn self_protect_blocks_tampering_but_allows_reads() {
        let pol = Path::new("/tmp/my-policy.yaml");
        let aud = Path::new("/tmp/audit.jsonl");

        assert!(
            check_self_protect(&["cat /tmp/my-policy.yaml".to_string()], None, pol, aud).is_none()
        );
        assert_eq!(
            check_self_protect(&["rm -f /tmp/my-policy.yaml".to_string()], None, pol, aud)
                .unwrap()
                .rule
                .as_deref(),
            Some("self-protect")
        );
        // Windows mixed path separators (`\` vs `/`) must still match protected policy/hook paths.
        let win_pol = Path::new(r"C:\Users\dev\strict.yaml");
        assert_eq!(
            check_self_protect(
                &["C:/Users/dev/strict.yaml".to_string()],
                Some("Write"),
                win_pol,
                aud
            )
            .unwrap()
            .rule
            .as_deref(),
            Some("self-protect")
        );
        assert_eq!(
            check_self_protect(
                &[r"C:\Users\dev\.claude\settings.json".to_string()],
                Some("Edit"),
                win_pol,
                aud
            )
            .unwrap()
            .rule
            .as_deref(),
            Some("self-protect")
        );
        assert_eq!(
            check_self_protect(
                &["~/.claude/settings.json".to_string()],
                Some("Write"),
                pol,
                aud
            )
            .unwrap()
            .rule
            .as_deref(),
            Some("self-protect")
        );
        assert_eq!(
            check_self_protect(&["agent-gate unhook".to_string()], None, pol, aud)
                .unwrap()
                .rule
                .as_deref(),
            Some("self-protect")
        );
        assert_eq!(
            check_self_protect(&["agent-gate mode observe".to_string()], None, pol, aud)
                .unwrap()
                .rule
                .as_deref(),
            Some("self-protect")
        );
    }

    #[test]
    fn circuit_breaker_exempts_file_edits_and_gives_headroom_to_inspection_cmds() {
        let dir = std::env::temp_dir().join(format!(
            "agent-gate-cb-{}-{}",
            audit::now_unix(),
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let audit_path = dir.join("audit.jsonl");
        let audit_cfg = crate::config::AuditConfig {
            path: audit_path.clone(),
            max_days: 30,
            max_mb: 20,
            fail_closed: false,
        };
        let cb = CircuitBreakerConfig {
            max_repeats: 3,
            window_secs: 60,
        };

        // 5 iterative Edit calls on the same file must NOT trip circuit-breaker.
        for _ in 0..5 {
            audit::append(
                &audit_cfg,
                &audit::Record {
                    ts: audit::now_unix(),
                    action: "allow".to_string(),
                    mode: "enforce".to_string(),
                    request_id: None,
                    source: Some("hook".to_string()),
                    agent: Some("claude".to_string()),
                    tool: Some("Edit".to_string()),
                    latency_ms: Some(1),
                    rule: None,
                    reason: None,
                    command: Some("src/main.rs".to_string()),
                },
            )
            .unwrap();
        }
        assert!(check_circuit_breaker("src/main.rs", Some("Edit"), &audit_path, &cb).is_none());

        // 5 `git status` runs (< 3 * 3 = 9) must NOT trip, while 9th DOES trip.
        for _ in 0..5 {
            audit::append(
                &audit_cfg,
                &audit::Record {
                    ts: audit::now_unix(),
                    action: "allow".to_string(),
                    mode: "enforce".to_string(),
                    request_id: None,
                    source: Some("hook".to_string()),
                    agent: Some("claude".to_string()),
                    tool: Some("Bash".to_string()),
                    latency_ms: Some(1),
                    rule: None,
                    reason: None,
                    command: Some("git status".to_string()),
                },
            )
            .unwrap();
        }
        assert!(check_circuit_breaker("git status", Some("Bash"), &audit_path, &cb).is_none());
        for _ in 0..4 {
            audit::append(
                &audit_cfg,
                &audit::Record {
                    ts: audit::now_unix(),
                    action: "allow".to_string(),
                    mode: "enforce".to_string(),
                    request_id: None,
                    source: Some("hook".to_string()),
                    agent: Some("claude".to_string()),
                    tool: Some("Bash".to_string()),
                    latency_ms: Some(1),
                    rule: None,
                    reason: None,
                    command: Some("git status".to_string()),
                },
            )
            .unwrap();
        }
        assert!(check_circuit_breaker("git status", Some("Bash"), &audit_path, &cb).is_some());

        // IDE/agent read-only git plumbing snapshot polling (e.g. `opencode`) never trips breaker.
        let poll = "git --git-dir /tmp/snap --work-tree /repo ls-files --others -z";
        for _ in 0..10 {
            audit::append(
                &audit_cfg,
                &audit::Record {
                    ts: audit::now_unix(),
                    action: "allow".to_string(),
                    mode: "enforce".to_string(),
                    request_id: None,
                    source: Some("shield".to_string()),
                    agent: Some("opencode-v2".to_string()),
                    tool: Some("git".to_string()),
                    latency_ms: Some(1),
                    rule: None,
                    reason: None,
                    command: Some(poll.to_string()),
                },
            )
            .unwrap();
        }
        assert!(check_circuit_breaker(poll, Some("git"), &audit_path, &cb).is_none());

        // Prior `circuit-breaker` block echoes do not count toward repeat thresholds.
        for _ in 0..6 {
            audit::append(
                &audit_cfg,
                &audit::Record {
                    ts: audit::now_unix(),
                    action: "block".to_string(),
                    mode: "enforce".to_string(),
                    request_id: None,
                    source: Some("shield".to_string()),
                    agent: Some("opencode-v2".to_string()),
                    tool: Some("git".to_string()),
                    latency_ms: Some(1),
                    rule: Some("circuit-breaker".to_string()),
                    reason: Some("loop".to_string()),
                    command: Some("git commit -m retry".to_string()),
                },
            )
            .unwrap();
        }
        assert!(
            check_circuit_breaker("git commit -m retry", Some("git"), &audit_path, &cb).is_none()
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn workspace_jail_blocks_symlink_and_dangling_symlink_escapes() {
        use std::os::unix::fs::symlink;
        let base = std::env::temp_dir().join(format!(
            "agent-gate-sym-{}-{}",
            audit::now_unix(),
            std::process::id()
        ));
        let ws = base.join("ws");
        let outside = base.join("outside");
        std::fs::create_dir_all(&ws).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        let secret = outside.join("secret.txt");
        std::fs::write(&secret, "top-secret").unwrap();

        // 1. Direct symlink inside workspace pointing to outside file
        let link_file = ws.join("innocent.txt");
        symlink(&secret, &link_file).unwrap();
        let ev1 = check_workspace_jail(&["./innocent.txt".to_string()], &[], Some("Write"), &ws);
        assert_eq!(ev1.unwrap().rule.as_deref(), Some("workspace-jail"));

        // 2. Symlinked directory inside workspace pointing outside (with AND without leading `./`)
        let link_dir = ws.join("sub");
        symlink(&outside, &link_dir).unwrap();
        let ev2 = check_workspace_jail(&["./sub/new.txt".to_string()], &[], Some("Write"), &ws);
        assert_eq!(ev2.unwrap().rule.as_deref(), Some("workspace-jail"));
        let ev2b = check_workspace_jail(&["sub/new_bare.txt".to_string()], &[], Some("Write"), &ws);
        assert_eq!(ev2b.unwrap().rule.as_deref(), Some("workspace-jail"));

        // 3. Dangling symlink inside workspace pointing to non-existent outside target
        let dangling = ws.join("dangling.txt");
        symlink(outside.join("future.txt"), &dangling).unwrap();
        let ev3 = check_workspace_jail(&["dangling.txt".to_string()], &[], Some("Write"), &ws);
        assert_eq!(ev3.unwrap().rule.as_deref(), Some("workspace-jail"));

        // 4. Genuine file inside workspace is allowed
        let ev_ok = check_workspace_jail(&["./safe.txt".to_string()], &[], Some("Write"), &ws);
        assert!(ev_ok.is_none());

        let _ = std::fs::remove_dir_all(&base);
    }
}
