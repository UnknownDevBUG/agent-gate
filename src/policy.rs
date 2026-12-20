use std::collections::HashSet;
use std::path::{Component, Path, PathBuf};
use std::sync::OnceLock;

use anyhow::{Context, Result};
use regex::Regex;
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
    regex: Regex,
    tool: Option<String>,
    action: Action,
    reason: Option<String>,
}

/// Pre-compiled rule list so regexes are validated once and never recompiled per command.
pub struct CompiledPolicy {
    rules: Vec<CompiledRule>,
}

impl CompiledPolicy {
    pub fn compile(rules: &[Rule]) -> Result<Self> {
        let mut compiled = Vec::with_capacity(rules.len());
        for rule in rules {
            let regex = Regex::new(&rule.pattern)
                .with_context(|| format!("invalid regex in rule '{}'", rule.name))?;
            compiled.push(CompiledRule {
                name: rule.name.clone(),
                regex,
                tool: rule
                    .tool
                    .as_deref()
                    .map(str::trim)
                    .filter(|t| !t.is_empty())
                    .map(|t| t.to_ascii_lowercase()),
                action: rule.action,
                reason: rule.reason.clone(),
            });
        }
        Ok(Self { rules: compiled })
    }

    /// Evaluate rules in order with an optional tool name filter.
    pub fn evaluate_for_tool(&self, command: &str, tool_name: Option<&str>) -> Evaluation {
        let tool_lower = tool_name.map(|t| t.to_ascii_lowercase());
        for rule in &self.rules {
            if let Some(expected_tool) = rule.tool.as_deref() {
                if tool_lower.as_deref() != Some(expected_tool) {
                    continue;
                }
            }
            if rule.regex.is_match(command) {
                return Evaluation {
                    action: rule.action,
                    rule: Some(rule.name.clone()),
                    reason: rule.reason.clone(),
                };
            }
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
        Regex::new(r"(?i)\bagent-gate\b[^\n]*\b(unhook|unlock|mode\s+observe)\b")
            .expect("valid self-protect disable regex")
    });
    let mutate_re = MUTATE_CMD.get_or_init(|| {
        Regex::new(
            r"(?i)(>>?|(?:\b(rm|mv|cp|tee|chmod|chown|truncate|unlink|shred)\b)|\bsed\s+-[a-z]*i|\bperl\s+-[a-z]*i)",
        )
        .expect("valid self-protect mutate regex")
    });

    let is_write_tool = tool_name.is_some_and(|t| {
        matches!(
            t.to_ascii_lowercase().as_str(),
            "write" | "edit" | "multiedit" | "notebookedit" | "write_file" | "edit_file"
        )
    });

    let policy_str = policy_path.to_string_lossy().to_ascii_lowercase();
    let audit_str = audit_path.to_string_lossy().to_ascii_lowercase();
    let mut protected = vec![
        "agent-gate.yaml".to_string(),
        ".claude/settings.json".to_string(),
        ".claude/settings.local.json".to_string(),
        ".cursor/hooks.json".to_string(),
        ".gemini/settings.json".to_string(),
        ".codeium/windsurf/hooks.json".to_string(),
        ".windsurf/hooks.json".to_string(),
        "agent-gate/audit.jsonl".to_string(),
        "agent-gate/shell-wrapper".to_string(),
    ];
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
        let lower = candidate.to_ascii_lowercase();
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

/// When `workspace_only: true`, block write/edit tools targeting files outside `cwd`.
pub fn check_workspace_jail(
    candidates: &[String],
    tool_name: Option<&str>,
    cwd: &Path,
) -> Option<Evaluation> {
    let is_write_tool = tool_name.is_some_and(|t| {
        matches!(
            t.to_ascii_lowercase().as_str(),
            "write" | "edit" | "multiedit" | "notebookedit" | "write_file" | "edit_file"
        )
    });
    if !is_write_tool {
        return None;
    }
    let root = normalize_lexical(&std::fs::canonicalize(cwd).unwrap_or_else(|_| cwd.to_path_buf()));
    for candidate in candidates {
        let trimmed = candidate.trim();
        if trimmed.is_empty() || trimmed.contains('\n') {
            continue;
        }
        // Only treat path-like values as file targets (skip raw file content strings).
        let looks_like_path = trimmed.starts_with('/')
            || trimmed.starts_with("~/")
            || trimmed.starts_with("./")
            || trimmed.starts_with("../");
        if !looks_like_path {
            continue;
        }
        let expanded = audit::resolve_path(Path::new(trimmed));
        let abs = if expanded.is_absolute() {
            expanded
        } else {
            root.join(expanded)
        };
        let norm = normalize_lexical(&abs);
        if !norm.starts_with(&root) {
            return Some(Evaluation {
                action: Action::Block,
                rule: Some("workspace-jail".to_string()),
                reason: Some(format!(
                    "write target '{}' is outside workspace '{}'",
                    trimmed,
                    root.display()
                )),
            });
        }
    }
    None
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

/// Stop runaway agent loops when the same command repeats `>= max_repeats` times in `window_secs`.
pub fn check_circuit_breaker(
    command: &str,
    audit_path: &Path,
    cfg: &CircuitBreakerConfig,
) -> Option<Evaluation> {
    if cfg.max_repeats == 0 || cfg.window_secs == 0 || command.trim().is_empty() {
        return None;
    }
    let lines = audit::tail(audit_path, 48).ok()?;
    let now = audit::now_unix();
    let cutoff = now.saturating_sub(cfg.window_secs);
    let target = audit::redact(command);
    let repeats = lines
        .iter()
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
        .filter(|v| v.get("ts").and_then(Value::as_u64).unwrap_or(0) >= cutoff)
        .filter(|v| v.get("command").and_then(Value::as_str) == Some(target.as_str()))
        .count();
    if repeats >= cfg.max_repeats as usize {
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

/// Non-fatal policy hygiene warnings for `agent-gate check`.
pub fn lint_rules(rules: &[Rule]) -> Vec<String> {
    let mut warnings = Vec::new();
    let mut seen_names = HashSet::new();
    let mut seen_patterns: HashSet<(&str, Option<&str>)> = HashSet::new();
    let mut global_catch_all: Option<&str> = None;

    for rule in rules {
        if rule.name.trim().is_empty() {
            warnings.push("rule has an empty name".to_string());
        } else if !seen_names.insert(rule.name.as_str()) {
            warnings.push(format!("duplicate rule name '{}'", rule.name));
        }

        let tool_key = rule
            .tool
            .as_deref()
            .map(str::trim)
            .filter(|t| !t.is_empty());
        if let Some(prev) = global_catch_all {
            warnings.push(format!(
                "rule '{}' is shadowed by earlier catch-all rule '{prev}'",
                rule.name
            ));
        } else if !seen_patterns.insert((rule.pattern.as_str(), tool_key)) {
            warnings.push(format!(
                "rule '{}' repeats an earlier pattern and will never match",
                rule.name
            ));
        }

        if tool_key.is_none()
            && matches!(rule.pattern.trim(), "" | ".*" | "^.*$" | ".+")
            && global_catch_all.is_none()
        {
            global_catch_all = Some(rule.name.as_str());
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
}
