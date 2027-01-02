mod guards;

use std::collections::HashSet;

use anyhow::{Context, Result};
use regex::{Regex, RegexSet};

use crate::config::{Action, Rule};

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

pub use guards::{
    check_circuit_breaker, check_memory_poisoning, check_self_protect, check_workspace_jail,
    is_write_tool_name,
};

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
    use crate::audit;
    use crate::config::CircuitBreakerConfig;
    use std::path::Path;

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
