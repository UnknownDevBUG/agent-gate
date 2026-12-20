use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use regex::Regex;
use serde::Serialize;
use serde_json::Value;

use crate::config::AuditConfig;

#[derive(Debug, Serialize)]
pub struct Record {
    pub ts: u64,
    pub action: String,
    pub mode: String,
    pub rule: Option<String>,
    pub reason: Option<String>,
    pub command: Option<String>,
}

pub fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn home_dir() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
}

pub fn resolve_path(path: &Path) -> PathBuf {
    let text = path.to_string_lossy();
    if text == "~" {
        return home_dir().unwrap_or_else(|| path.to_path_buf());
    }
    if let Some(rest) = text.strip_prefix("~/") {
        if let Some(home) = home_dir() {
            return home.join(rest);
        }
    }
    path.to_path_buf()
}

pub fn append(config: &AuditConfig, record: &Record) -> Result<()> {
    let path = resolve_path(&config.path);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("cannot create audit directory {}", parent.display()))?;
    }
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
        .with_context(|| format!("cannot open audit log {}", path.display()))?;
    let line = serde_json::to_string(record)?;
    writeln!(file, "{line}")
        .with_context(|| format!("cannot write audit log {}", path.display()))?;
    prune(&path, config.max_days)?;
    Ok(())
}

/// Drop audit entries older than `max_days`. `0` disables pruning.
pub fn prune(path: &Path, max_days: u32) -> Result<()> {
    if max_days == 0 || !path.exists() {
        return Ok(());
    }
    let cutoff = now_unix().saturating_sub(u64::from(max_days) * 86_400);
    let content = fs::read_to_string(path)
        .with_context(|| format!("cannot read audit log {}", path.display()))?;
    let lines: Vec<&str> = content
        .lines()
        .filter(|line| !line.trim().is_empty())
        .collect();
    let kept: Vec<&str> = lines
        .iter()
        .copied()
        .filter(|line| match serde_json::from_str::<Value>(line) {
            Ok(value) => value
                .get("ts")
                .and_then(Value::as_u64)
                .map(|ts| ts >= cutoff)
                .unwrap_or(true),
            Err(_) => true,
        })
        .collect();
    if kept.len() == lines.len() {
        return Ok(());
    }
    let mut rewritten = kept.join("\n");
    if !rewritten.is_empty() {
        rewritten.push('\n');
    }
    fs::write(path, rewritten)
        .with_context(|| format!("cannot rewrite audit log {}", path.display()))?;
    Ok(())
}

pub fn tail(path: &Path, limit: usize) -> Result<Vec<String>> {
    if !path.exists() {
        return Ok(Vec::new());
    }
    let file = fs::File::open(path)
        .with_context(|| format!("cannot open audit log {}", path.display()))?;
    let reader = BufReader::new(file);
    let mut lines = Vec::new();
    for line in reader.lines() {
        let line = line.with_context(|| format!("cannot read audit log {}", path.display()))?;
        if !line.trim().is_empty() {
            lines.push(line);
        }
    }
    if lines.len() > limit {
        lines = lines.split_off(lines.len() - limit);
    }
    Ok(lines)
}

/// Remove common secret shapes before writing or displaying a command.
pub fn redact(input: &str) -> String {
    let patterns: [(&str, &str); 6] = [
        (
            r#"(?i)(api[_-]?key|token|secret|password|passwd)\s*[=:]\s*[^\s'"]+"#,
            "${1}=[REDACTED]",
        ),
        (
            r#"(?i)(authorization)\s*[:=]\s*(?:bearer\s+)?[^\s'"]+"#,
            "${1}=[REDACTED]",
        ),
        (r"sk-[A-Za-z0-9_-]{16,}", "[REDACTED]"),
        (r"gh[pousr]_[A-Za-z0-9]{20,}", "[REDACTED]"),
        (r"AKIA[0-9A-Z]{16}", "[REDACTED]"),
        (r"(?i)bearer\s+[A-Za-z0-9._\-]+", "Bearer [REDACTED]"),
    ];
    let mut out = input.to_string();
    for (pattern, replacement) in patterns {
        if let Ok(re) = Regex::new(pattern) {
            out = re.replace_all(&out, replacement).into_owned();
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_file(name: &str) -> PathBuf {
        let unique = format!("agent-gate-{}-{}-{name}", now_unix(), std::process::id());
        std::env::temp_dir().join(unique)
    }

    #[test]
    fn redact_hides_common_secrets() {
        let out = redact("curl -H 'Authorization: Bearer abc123' -d api_key=secretvalue https://x");
        assert!(!out.contains("secretvalue"));
        assert!(!out.contains("abc123"));
    }

    #[test]
    fn prune_drops_old_entries() {
        let path = temp_file("prune.jsonl");
        let now = now_unix();
        let old = format!("{{\"ts\":{},\"action\":\"allow\"}}", now - 10 * 86_400);
        let new = format!("{{\"ts\":{now},\"action\":\"block\"}}");
        fs::write(&path, format!("{old}\n{new}\n")).unwrap();

        prune(&path, 30).unwrap();
        let kept = fs::read_to_string(&path).unwrap();
        assert_eq!(kept.lines().count(), 2);

        prune(&path, 5).unwrap();
        let kept = fs::read_to_string(&path).unwrap();
        assert_eq!(kept.lines().count(), 1);
        assert!(kept.contains("block"));

        let _ = fs::remove_file(&path);
    }
}
