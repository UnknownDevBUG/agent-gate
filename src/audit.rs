use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latency_ms: Option<u64>,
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

/// Format a Unix timestamp (seconds) as `YYYY-MM-DD HH:MM:SSZ` without extra crates.
pub fn format_ts(ts: u64) -> String {
    let secs_of_day = ts % 86_400;
    let days = (ts / 86_400) as i64;
    let (year, month, day) = civil_from_days(days);
    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    let second = secs_of_day % 60;
    format!("{year:04}-{month:02}-{day:02} {hour:02}:{minute:02}:{second:02}Z")
}

/// Howard Hinnant's civil-from-days algorithm (days since 1970-01-01).
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(m <= 2);
    (year, m as u32, d as u32)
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
    prune_jsonl(&path, config.max_days, config.max_mb)?;
    Ok(())
}

/// Drop JSONL entries older than `max_days` and trim oldest lines when file exceeds `max_mb` MiB.
/// `0` disables either limit. Fast-paths via metadata + first-line check, then rewrites atomically.
pub fn prune_jsonl(path: &Path, max_days: u32, max_mb: u32) -> Result<()> {
    let max_bytes = u64::from(max_mb) * 1024 * 1024;
    prune_jsonl_bytes(path, max_days, max_bytes)
}

pub fn prune_jsonl_bytes(path: &Path, max_days: u32, max_bytes: u64) -> Result<()> {
    if (max_days == 0 && max_bytes == 0) || !path.exists() {
        return Ok(());
    }
    let over_size = max_bytes > 0
        && fs::metadata(path)
            .map(|m| m.len() > max_bytes)
            .unwrap_or(false);
    let cutoff = if max_days > 0 {
        Some(now_unix().saturating_sub(u64::from(max_days) * 86_400))
    } else {
        None
    };
    let over_age = match cutoff {
        Some(c) => needs_prune(path, c)?,
        None => false,
    };
    if !over_size && !over_age {
        return Ok(());
    }

    let content =
        fs::read_to_string(path).with_context(|| format!("cannot read log {}", path.display()))?;
    let lines: Vec<&str> = content
        .lines()
        .filter(|line| !line.trim().is_empty())
        .collect();
    let mut kept: Vec<&str> = match cutoff {
        Some(c) => lines
            .iter()
            .copied()
            .filter(|line| line_ts(line).map(|ts| ts >= c).unwrap_or(true))
            .collect(),
        None => lines.clone(),
    };

    if max_bytes > 0 {
        let mut total_bytes: u64 = kept.iter().map(|l| l.len() as u64 + 1).sum();
        if total_bytes > max_bytes {
            let mut drop_n = 0;
            while drop_n + 1 < kept.len() && total_bytes > max_bytes {
                total_bytes = total_bytes.saturating_sub(kept[drop_n].len() as u64 + 1);
                drop_n += 1;
            }
            kept.drain(0..drop_n);
        }
    }

    if kept.len() == lines.len() && !over_size {
        return Ok(());
    }

    let mut rewritten = kept.join("\n");
    if !rewritten.is_empty() {
        rewritten.push('\n');
    }
    atomic_write(path, rewritten.as_bytes())
        .with_context(|| format!("cannot rewrite log {}", path.display()))?;
    Ok(())
}

fn needs_prune(path: &Path, cutoff: u64) -> Result<bool> {
    let file = fs::File::open(path)
        .with_context(|| format!("cannot open audit log {}", path.display()))?;
    let reader = BufReader::new(file);
    for line in reader.lines() {
        let line = line.with_context(|| format!("cannot read audit log {}", path.display()))?;
        if line.trim().is_empty() {
            continue;
        }
        return Ok(line_ts(&line).is_some_and(|ts| ts < cutoff));
    }
    Ok(false)
}

fn line_ts(line: &str) -> Option<u64> {
    serde_json::from_str::<Value>(line)
        .ok()?
        .get("ts")
        .and_then(Value::as_u64)
}

fn atomic_write(path: &Path, bytes: &[u8]) -> Result<()> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("audit.jsonl");
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp = parent.join(format!(".{file_name}.tmp.{}.{nanos}", std::process::id()));
    let write_res = (|| -> Result<()> {
        let mut file = OpenOptions::new().write(true).create_new(true).open(&tmp)?;
        file.write_all(bytes)?;
        file.sync_all().ok();
        fs::rename(&tmp, path)?;
        Ok(())
    })();
    if write_res.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    write_res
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

fn redaction_rules() -> &'static [(Regex, &'static str)] {
    static RULES: OnceLock<Vec<(Regex, &'static str)>> = OnceLock::new();
    RULES.get_or_init(|| {
        let defs: [(&str, &str); 11] = [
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
            // Slack & Telegram bot tokens
            (r"xox[baprs]-[A-Za-z0-9-]{10,}", "[REDACTED]"),
            (r"(?i)bearer\s+[A-Za-z0-9._\-]+", "Bearer [REDACTED]"),
        ];
        defs.iter()
            .filter_map(|(pattern, replacement)| {
                Regex::new(pattern).ok().map(|re| (re, *replacement))
            })
            .collect()
    })
}

/// Remove common secret shapes before writing or displaying a command.
pub fn redact(input: &str) -> String {
    let mut out = input.to_string();
    for (re, replacement) in redaction_rules() {
        out = re.replace_all(&out, *replacement).into_owned();
    }
    // Telegram bot token format: <digits>:AA<chars> (separate pass to avoid interfering with ports)
    static TG_TOKEN: OnceLock<Regex> = OnceLock::new();
    let tg = TG_TOKEN.get_or_init(|| {
        Regex::new(r"\b[0-9]{8,10}:AA[A-Za-z0-9_-]{30,}\b").expect("valid telegram regex")
    });
    tg.replace_all(&out, "[REDACTED]").into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_file(name: &str) -> PathBuf {
        let unique = format!("agent-gate-{}-{}-{name}", now_unix(), std::process::id());
        std::env::temp_dir().join(unique)
    }

    #[test]
    fn redact_hides_common_and_quoted_secrets() {
        let sample = format!(
            "curl -H '{}: {} abc123' -d api_key=\"my secret val\" https://alice:s3cr3t@example.com",
            "Authorization", "Bearer"
        );
        let out = redact(&sample);
        assert!(!out.contains("my secret val"));
        assert!(!out.contains("abc123"));
        assert!(!out.contains("s3cr3t"));
        assert!(out.contains("https://alice:[REDACTED]@example.com"));
    }

    #[test]
    fn redact_hides_provider_tokens() {
        let anth = format!("sk-ant-{}", "abcdefghijklmnop1234");
        let gh = format!("github_pat_{}", "abcdefghijklmnop123456");
        let tg = format!("123456789:AA{}", "abcdefghijklmnopqrstuvwxyz12345");
        let out = redact(&format!("echo {anth} {gh} {tg}"));
        assert!(!out.contains(&anth));
        assert!(!out.contains(&gh));
        assert!(!out.contains(&tg));
    }

    #[test]
    fn format_ts_formats_epoch_and_known_date() {
        assert_eq!(format_ts(0), "1970-01-01 00:00:00Z");
        assert_eq!(format_ts(1_700_000_000), "2023-11-14 22:13:20Z");
    }

    #[test]
    fn prune_drops_old_entries_and_caps_size() {
        let path = temp_file("prune.jsonl");
        let now = now_unix();
        let old = format!("{{\"ts\":{},\"action\":\"allow\"}}", now - 10 * 86_400);
        let new = format!("{{\"ts\":{now},\"action\":\"block\"}}");
        fs::write(&path, format!("{old}\n{new}\n")).unwrap();

        prune_jsonl(&path, 30, 0).unwrap();
        let kept = fs::read_to_string(&path).unwrap();
        assert_eq!(kept.lines().count(), 2);

        prune_jsonl(&path, 5, 0).unwrap();
        let kept = fs::read_to_string(&path).unwrap();
        assert_eq!(kept.lines().count(), 1);
        assert!(kept.contains("block"));

        // Size cap keeps only the newest entries that fit.
        let e1 = format!("{{\"ts\":{now},\"action\":\"allow\",\"command\":\"first-entry\"}}");
        let e2 = format!("{{\"ts\":{now},\"action\":\"block\",\"command\":\"second-entry\"}}");
        let e3 = format!("{{\"ts\":{now},\"action\":\"block\",\"command\":\"third-entry\"}}");
        fs::write(&path, format!("{e1}\n{e2}\n{e3}\n")).unwrap();
        prune_jsonl_bytes(&path, 0, (e3.len() + 4) as u64).unwrap();
        let kept = fs::read_to_string(&path).unwrap();
        assert_eq!(kept.lines().count(), 1);
        assert!(kept.contains("third-entry"));

        let _ = fs::remove_file(&path);
    }
}
