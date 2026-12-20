use std::collections::HashSet;

use anyhow::{Context, Result};
use regex::Regex;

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
}
