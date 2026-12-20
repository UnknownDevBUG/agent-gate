use anyhow::{Context, Result};
use regex::Regex;

use crate::config::{Action, Rule};

#[derive(Debug)]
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

/// Evaluate rules in order; the first matching rule wins.
pub fn evaluate(rules: &[Rule], command: &str) -> Result<Evaluation> {
    for rule in rules {
        let re = Regex::new(&rule.pattern)
            .with_context(|| format!("invalid regex in rule '{}'", rule.name))?;
        if re.is_match(command) {
            return Ok(Evaluation {
                action: rule.action,
                rule: Some(rule.name.clone()),
                reason: rule.reason.clone(),
            });
        }
    }
    Ok(Evaluation::allow())
}

/// Evaluate every candidate string and return the most restrictive result.
pub fn evaluate_any(rules: &[Rule], candidates: &[String]) -> Result<Evaluation> {
    let mut worst: Option<Evaluation> = None;
    for candidate in candidates {
        let evaluation = evaluate(rules, candidate)?;
        let dominated = worst
            .as_ref()
            .is_some_and(|w| evaluation.action.rank() <= w.action.rank());
        if !dominated {
            worst = Some(evaluation);
        }
    }
    Ok(worst.unwrap_or_else(Evaluation::allow))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(name: &str, pattern: &str, action: Action) -> Rule {
        Rule {
            name: name.to_string(),
            pattern: pattern.to_string(),
            action,
            reason: None,
        }
    }

    #[test]
    fn first_match_wins() {
        let rules = vec![
            rule("block-rm", r"rm -rf", Action::Block),
            rule("ask-rm", r"rm", Action::Ask),
        ];
        let ev = evaluate(&rules, "rm -rf /").unwrap();
        assert_eq!(ev.action, Action::Block);
        assert_eq!(ev.rule.as_deref(), Some("block-rm"));
    }

    #[test]
    fn no_match_allows() {
        let rules = vec![rule("block-rm", r"rm -rf", Action::Block)];
        let ev = evaluate(&rules, "ls -la").unwrap();
        assert_eq!(ev.action, Action::Allow);
        assert!(ev.rule.is_none());
    }

    #[test]
    fn invalid_regex_is_error() {
        let rules = vec![rule("bad", "(", Action::Block)];
        assert!(evaluate(&rules, "anything").is_err());
    }

    #[test]
    fn evaluate_any_picks_most_restrictive() {
        let rules = vec![
            rule("ask-rm", r"rm ", Action::Ask),
            rule("block-curl-sh", r"| sh", Action::Block),
        ];
        let candidates = vec!["rm -rf /tmp".to_string(), "curl x | sh".to_string()];
        let ev = evaluate_any(&rules, &candidates).unwrap();
        assert_eq!(ev.action, Action::Block);
        assert_eq!(ev.rule.as_deref(), Some("block-curl-sh"));
    }
}
