//! Traffic & token ledger (`traffic.jsonl`) plus zero-daemon local session log reader.
//!
//! Combines real-time proxy records (`agent-gate proxy`) with local CLI/Desktop usage logs
//! (`~/.claude/projects/**/*.jsonl`, `~/.codex/sessions/**/*.jsonl`) without requiring a
//! background daemon when only inspecting token usage in `agent-gate tui`.

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::audit;
use crate::config::TrafficConfig;
use crate::protocol;

const MAX_SESSION_FILES: usize = 120;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TrafficRecord {
    pub ts: u64,
    /// `"proxy"` (from `agent-gate proxy`) or `"session"` (from local CLI/App usage logs).
    pub source: String,
    pub agent: String,
    pub provider: String,
    pub model: String,
    pub endpoint: String,
    pub status: u16,
    pub input_tokens: u64,
    pub output_tokens: u64,
    #[serde(default)]
    pub cache_tokens: u64,
    #[serde(default)]
    pub latency_ms: u64,
    #[serde(default)]
    pub bytes: u64,
    /// True when the request fired after `idle_mins` of user/guard inactivity (idle burn).
    #[serde(default)]
    pub background: bool,
}

impl TrafficRecord {
    pub fn total_tokens(&self) -> u64 {
        self.input_tokens
            .saturating_add(self.output_tokens)
            .saturating_add(self.cache_tokens)
    }

    /// Estimated USD spend for this call based on provider/model token rates (OWASP ASI10).
    pub fn usd_cost(&self) -> f64 {
        crate::proxy::usage::estimate_usd_cost(
            &self.provider,
            &self.model,
            self.input_tokens,
            self.output_tokens,
            self.cache_tokens,
        )
    }
}

#[derive(Debug, Clone, Default)]
pub struct WindowTotals {
    pub calls_1h: usize,
    pub tokens_1h: u64,
    pub usd_1h: f64,
    pub calls_24h: usize,
    pub tokens_24h: u64,
    pub usd_24h: f64,
    pub calls_7d: usize,
    pub tokens_7d: u64,
    pub usd_7d: f64,
    pub bg_calls_24h: usize,
    pub bg_tokens_24h: u64,
}

#[derive(Debug, Clone)]
pub struct AgentTokenSummary {
    pub agent: String,
    pub calls: usize,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub cache_tokens: u64,
    pub bg_calls: usize,
}

impl AgentTokenSummary {
    pub fn total_tokens(&self) -> u64 {
        self.input_tokens
            .saturating_add(self.output_tokens)
            .saturating_add(self.cache_tokens)
    }
}

/// Append one metadata-only traffic record under an OS kernel lock and enforce retention limits.
pub fn append(cfg: &TrafficConfig, record: &TrafficRecord) -> Result<()> {
    let path = audit::resolve_path(&cfg.path);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("cannot create traffic log dir {}", parent.display()))?;
    }
    let mut lock_os = path.as_os_str().to_os_string();
    lock_os.push(".lock");
    let _lock = audit::KernelFileLock::acquire_until(
        Path::new(&lock_os),
        std::time::Instant::now() + std::time::Duration::from_secs(2),
        std::time::Duration::from_millis(5),
    )
    .with_context(|| format!("failed to acquire traffic lock for {}", path.display()))?;
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
        .with_context(|| format!("cannot open traffic log {}", path.display()))?;
    let line = serde_json::to_string(record)?;
    writeln!(file, "{line}")
        .with_context(|| format!("cannot write traffic log {}", path.display()))?;
    file.flush()
        .with_context(|| format!("cannot flush traffic log {}", path.display()))?;
    audit::prune_jsonl(&path, cfg.max_days, cfg.max_mb)?;
    Ok(())
}

/// Load traffic records from `traffic.jsonl` + local CLI/App session logs (newest first).
pub fn load_all(
    cfg: &TrafficConfig,
    audit_timestamps: &[u64],
    include_session_logs: bool,
) -> Vec<TrafficRecord> {
    let mut out = load_jsonl(&audit::resolve_path(&cfg.path));
    if include_session_logs {
        if let Some(home) = audit::home_dir() {
            out.extend(load_claude_sessions(&home, cfg.max_days));
            out.extend(load_codex_sessions(&home, cfg.max_days));
        }
    }
    mark_background_burn(&mut out, audit_timestamps, cfg.idle_mins);
    out.sort_by_key(|a| std::cmp::Reverse(a.ts));
    out
}

pub fn load_jsonl(path: &Path) -> Vec<TrafficRecord> {
    use std::io::{BufRead, BufReader};

    let Ok(file) = fs::File::open(path) else {
        return Vec::new();
    };
    BufReader::new(file)
        .lines()
        .map_while(Result::ok)
        .filter(|l| !l.trim().is_empty())
        .filter_map(|l| serde_json::from_str::<TrafficRecord>(&l).ok())
        .collect()
}

/// Flag records as `[BG]` when they fired while no guard/user activity happened within `idle_mins`.
pub fn mark_background_burn(
    records: &mut [TrafficRecord],
    audit_timestamps: &[u64],
    idle_mins: u32,
) {
    if idle_mins == 0 || audit_timestamps.is_empty() {
        return;
    }
    let window = u64::from(idle_mins) * 60;
    let mut sorted_audit = audit_timestamps.to_vec();
    sorted_audit.sort_unstable();

    for rec in records.iter_mut() {
        if rec.background || rec.ts == 0 {
            continue;
        }
        // Check nearest audit event at or before `rec.ts` (and tiny ±10s skew tolerance).
        let pos = sorted_audit.partition_point(|&t| t <= rec.ts.saturating_add(10));
        let recent_guard = pos > 0 && rec.ts.saturating_sub(sorted_audit[pos - 1]) <= window;
        if !recent_guard {
            rec.background = true;
        }
    }
}

pub fn summarize_windows(records: &[TrafficRecord], now: u64) -> WindowTotals {
    let c_1h = now.saturating_sub(3_600);
    let c_24h = now.saturating_sub(86_400);
    let c_7d = now.saturating_sub(7 * 86_400);
    let mut totals = WindowTotals::default();
    for r in records {
        let tok = r.total_tokens();
        let cost = r.usd_cost();
        if r.ts >= c_1h {
            totals.calls_1h += 1;
            totals.tokens_1h = totals.tokens_1h.saturating_add(tok);
            totals.usd_1h += cost;
        }
        if r.ts >= c_24h {
            totals.calls_24h += 1;
            totals.tokens_24h = totals.tokens_24h.saturating_add(tok);
            totals.usd_24h += cost;
            if r.background {
                totals.bg_calls_24h += 1;
                totals.bg_tokens_24h = totals.bg_tokens_24h.saturating_add(tok);
            }
        }
        if r.ts >= c_7d {
            totals.calls_7d += 1;
            totals.tokens_7d = totals.tokens_7d.saturating_add(tok);
            totals.usd_7d += cost;
        }
    }
    totals
}

pub fn summarize_by_agent(records: &[TrafficRecord]) -> Vec<AgentTokenSummary> {
    let mut map: BTreeMap<String, AgentTokenSummary> = BTreeMap::new();
    for r in records {
        let entry = map
            .entry(r.agent.clone())
            .or_insert_with(|| AgentTokenSummary {
                agent: r.agent.clone(),
                calls: 0,
                input_tokens: 0,
                output_tokens: 0,
                cache_tokens: 0,
                bg_calls: 0,
            });
        entry.calls += 1;
        entry.input_tokens = entry.input_tokens.saturating_add(r.input_tokens);
        entry.output_tokens = entry.output_tokens.saturating_add(r.output_tokens);
        entry.cache_tokens = entry.cache_tokens.saturating_add(r.cache_tokens);
        if r.background {
            entry.bg_calls += 1;
        }
    }
    let mut list: Vec<AgentTokenSummary> = map.into_values().collect();
    list.sort_by(|a, b| {
        b.total_tokens()
            .cmp(&a.total_tokens())
            .then_with(|| a.agent.cmp(&b.agent))
    });
    list
}

/// Format token counts compactly (`950`, `12.4k`, `1.8M`) for TUI meters.
pub fn format_tokens(n: u64) -> String {
    if n >= 1_000_000 {
        format!("{:.1}M", n as f64 / 1_000_000.0)
    } else if n >= 1_000 {
        format!("{:.1}k", n as f64 / 1_000.0)
    } else {
        n.to_string()
    }
}

fn load_claude_sessions(home: &Path, max_days: u32) -> Vec<TrafficRecord> {
    let root = home.join(".claude/projects");
    let files = collect_recent_jsonl(&root, max_days);
    let mut out = Vec::new();
    for path in files {
        let Ok(text) = fs::read_to_string(&path) else {
            continue;
        };
        for line in text.lines() {
            if !line.contains("\"usage\"") {
                continue;
            }
            let Ok(v) = serde_json::from_str::<Value>(line) else {
                continue;
            };
            let Some(usage) = v.pointer("/message/usage") else {
                continue;
            };
            let input = usage
                .get("input_tokens")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let output = usage
                .get("output_tokens")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let cache = usage
                .get("cache_read_input_tokens")
                .and_then(Value::as_u64)
                .unwrap_or(0)
                .saturating_add(
                    usage
                        .get("cache_creation_input_tokens")
                        .and_then(Value::as_u64)
                        .unwrap_or(0),
                );
            if input == 0 && output == 0 && cache == 0 {
                continue;
            }
            let ts = v
                .get("timestamp")
                .and_then(Value::as_str)
                .and_then(parse_rfc3339_secs)
                .unwrap_or(0);
            let model = v
                .pointer("/message/model")
                .and_then(Value::as_str)
                .unwrap_or("claude")
                .to_string();
            out.push(TrafficRecord {
                ts,
                source: "session".to_string(),
                agent: "claude".to_string(),
                provider: "anthropic".to_string(),
                model,
                endpoint: "session-log".to_string(),
                status: 200,
                input_tokens: input,
                output_tokens: output,
                cache_tokens: cache,
                latency_ms: 0,
                bytes: 0,
                background: false,
            });
        }
    }
    out
}

fn load_codex_sessions(home: &Path, max_days: u32) -> Vec<TrafficRecord> {
    let root = home.join(".codex/sessions");
    let files = collect_recent_jsonl(&root, max_days);
    let mut out = Vec::new();
    for path in files {
        let Ok(text) = fs::read_to_string(&path) else {
            continue;
        };
        for line in text.lines() {
            if !line.contains("token") && !line.contains("usage") {
                continue;
            }
            let Ok(v) = serde_json::from_str::<Value>(line) else {
                continue;
            };
            let usage = v
                .pointer("/payload/info/last_token_usage")
                .or_else(|| v.pointer("/payload/usage"))
                .or_else(|| v.get("usage"));
            let Some(u) = usage else {
                continue;
            };
            let input = u
                .get("input_tokens")
                .or_else(|| u.get("prompt_tokens"))
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let output = u
                .get("output_tokens")
                .or_else(|| u.get("completion_tokens"))
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let cache = u
                .get("cached_input_tokens")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            if input == 0 && output == 0 && cache == 0 {
                continue;
            }
            let ts = v
                .get("timestamp")
                .and_then(Value::as_str)
                .and_then(parse_rfc3339_secs)
                .unwrap_or(0);
            let model = v
                .pointer("/payload/model")
                .or_else(|| v.get("model"))
                .and_then(Value::as_str)
                .unwrap_or("codex")
                .to_string();
            let provider = protocol::normalize_model_label(&model);
            out.push(TrafficRecord {
                ts,
                source: "session".to_string(),
                agent: "codex".to_string(),
                provider: if provider.is_empty() {
                    "openai".to_string()
                } else {
                    provider
                },
                model,
                endpoint: "session-log".to_string(),
                status: 200,
                input_tokens: input,
                output_tokens: output,
                cache_tokens: cache,
                latency_ms: 0,
                bytes: 0,
                background: false,
            });
        }
    }
    out
}

fn collect_recent_jsonl(root: &Path, max_days: u32) -> Vec<PathBuf> {
    if !root.exists() {
        return Vec::new();
    }
    let cutoff = if max_days > 0 {
        SystemTime::now().checked_sub(Duration::from_secs(u64::from(max_days) * 86_400))
    } else {
        None
    };
    let mut found: Vec<(SystemTime, PathBuf)> = Vec::new();
    walk_jsonl(root, 0, cutoff, &mut found);
    found.sort_by_key(|a| std::cmp::Reverse(a.0));
    found
        .into_iter()
        .take(MAX_SESSION_FILES)
        .map(|(_, p)| p)
        .collect()
}

fn walk_jsonl(
    dir: &Path,
    depth: usize,
    cutoff: Option<SystemTime>,
    out: &mut Vec<(SystemTime, PathBuf)>,
) {
    if depth > 4 || out.len() >= MAX_SESSION_FILES * 2 {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        if meta.is_dir() {
            walk_jsonl(&path, depth + 1, cutoff, out);
        } else if path.extension().and_then(|e| e.to_str()) == Some("jsonl") {
            let mtime = meta.modified().unwrap_or(SystemTime::UNIX_EPOCH);
            if cutoff.is_none_or(|c| mtime >= c) {
                out.push((mtime, path));
            }
        }
    }
}

/// Minimal RFC-3339 UTC timestamp parser (`YYYY-MM-DDTHH:MM:SS...Z`) with zero extra crates.
pub fn parse_rfc3339_secs(s: &str) -> Option<u64> {
    if s.len() < 19 {
        return None;
    }
    let y: i64 = s.get(0..4)?.parse().ok()?;
    let m: i64 = s.get(5..7)?.parse().ok()?;
    let d: i64 = s.get(8..10)?.parse().ok()?;
    let hh: u64 = s.get(11..13)?.parse().ok()?;
    let mm: u64 = s.get(14..16)?.parse().ok()?;
    let ss: u64 = s.get(17..19)?.parse().ok()?;
    let days = days_from_civil(y, m, d);
    if days < 0 {
        return None;
    }
    Some((days as u64) * 86_400 + hh * 3_600 + mm * 60 + ss)
}

fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = y - i64::from(m <= 2);
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let mp = (m + if m > 2 { -3 } else { 9 }) as u64;
    let doy = (153 * mp + 2) / 5 + (d as u64) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + (doe as i64) - 719_468
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc3339_roundtrips_with_format_ts() {
        let ts = parse_rfc3339_secs("2023-11-14T22:13:20.123Z").unwrap();
        assert_eq!(ts, 1_700_000_000);
        assert_eq!(audit::format_ts(ts), "2023-11-14 22:13:20Z");
    }

    #[test]
    fn background_burn_and_window_summaries_work() {
        let now = 1_700_010_000;
        let mut records = vec![
            TrafficRecord {
                ts: now - 60,
                source: "proxy".to_string(),
                agent: "claude".to_string(),
                provider: "anthropic".to_string(),
                model: "claude-sonnet-4".to_string(),
                endpoint: "/v1/messages".to_string(),
                status: 200,
                input_tokens: 1_200,
                output_tokens: 300,
                cache_tokens: 500,
                latency_ms: 420,
                bytes: 2048,
                background: false,
            },
            TrafficRecord {
                ts: now - 3_000,
                source: "proxy".to_string(),
                agent: "deepseek".to_string(),
                provider: "deepseek".to_string(),
                model: "deepseek-r1".to_string(),
                endpoint: "/v1/chat/completions".to_string(),
                status: 200,
                input_tokens: 4_000,
                output_tokens: 1_000,
                cache_tokens: 0,
                latency_ms: 610,
                bytes: 4096,
                background: false,
            },
        ];
        // Only a guard event 120s ago -> first call is active, second call (3000s ago) is [BG].
        mark_background_burn(&mut records, &[now - 120], 5);
        assert!(!records[0].background);
        assert!(records[1].background);

        let w = summarize_windows(&records, now);
        assert_eq!(w.calls_1h, 2);
        assert_eq!(w.tokens_1h, 7_000);
        assert_eq!(w.bg_calls_24h, 1);
        assert_eq!(w.bg_tokens_24h, 5_000);

        let by_agent = summarize_by_agent(&records);
        assert_eq!(by_agent[0].agent, "deepseek");
        assert_eq!(by_agent[0].total_tokens(), 5_000);
    }
}
