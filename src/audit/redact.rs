//! Single-pass `RegexSet` secret redaction before logs, alerts, or terminal output.

use std::sync::OnceLock;

use regex::{Regex, RegexSet};

struct RedactionMatcher {
    set: RegexSet,
    rules: Vec<(Regex, &'static str)>,
}

fn redaction_matcher() -> &'static RedactionMatcher {
    static MATCHER: OnceLock<RedactionMatcher> = OnceLock::new();
    MATCHER.get_or_init(|| {
        let defs: [(&str, &str); 12] = [
            // Quoted key=value / key: "value" secrets (handles whitespace inside quotes)
            (
                r#"(?i)(api[_-]?key|token|secret|password|passwd)\s*([=:])\s*(?:"[^"]*"|'[^']*')"#,
                "${1}${2}[REDACTED]",
            ),
            // Unquoted key=value / key: value secrets
            (
                r#"(?i)(api[_-]?key|token|secret|password|passwd)\s*([=:])\s*[^\s'"]+"#,
                "${1}${2}[REDACTED]",
            ),
            // Authorization header with optional Bearer prefix
            (
                r#"(?i)(authorization)\s*[:=]\s*(?:bearer\s+)?[^\s'"]+"#,
                "${1}=[REDACTED]",
            ),
            // Credentials embedded in URLs (https://user:pass@host)
            (r"(https?://[^/\s:@]+):[^/\s@]+@", "${1}:[REDACTED]@"),
            // Anthropic / OpenAI keys
            (r"sk-ant-[A-Za-z0-9_-]{16,}", "[REDACTED]"),
            (r"sk-[A-Za-z0-9_-]{16,}", "[REDACTED]"),
            // GitHub tokens (classic + fine-grained)
            (r"gh[pousr]_[A-Za-z0-9]{20,}", "[REDACTED]"),
            (r"github_pat_[A-Za-z0-9_]{20,}", "[REDACTED]"),
            // AWS access key IDs
            (r"AKIA[0-9A-Z]{16}", "[REDACTED]"),
            // Slack tokens
            (r"xox[baprs]-[A-Za-z0-9-]{10,}", "[REDACTED]"),
            // Generic Bearer tokens
            (r"(?i)bearer\s+[A-Za-z0-9._\-]+", "Bearer [REDACTED]"),
            // Telegram bot token format: <digits>:AA<chars>
            (r"\b[0-9]{8,10}:AA[A-Za-z0-9_-]{30,}\b", "[REDACTED]"),
        ];
        let patterns: Vec<&str> = defs.iter().map(|(p, _)| *p).collect();
        let set = RegexSet::new(&patterns).expect("valid redaction regex set");
        let rules = defs
            .iter()
            .map(|(pattern, replacement)| {
                (
                    Regex::new(pattern).expect("valid redaction regex"),
                    *replacement,
                )
            })
            .collect();
        RedactionMatcher { set, rules }
    })
}

/// Remove common secret shapes before writing or displaying a command.
/// Uses a single-pass `RegexSet` fast-path so clean strings avoid 12 regex scans and extra clones.
pub fn redact(input: &str) -> String {
    let matcher = redaction_matcher();
    let hits = matcher.set.matches(input);
    if !hits.matched_any() {
        return input.to_string();
    }
    let mut out = input.to_string();
    for idx in hits.into_iter() {
        let (re, replacement) = &matcher.rules[idx];
        out = re.replace_all(&out, *replacement).into_owned();
    }
    out
}
