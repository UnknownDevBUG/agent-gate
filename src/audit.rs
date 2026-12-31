use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use regex::{Regex, RegexSet};
use serde::Serialize;
use serde_json::{json, Value};

use crate::config::AuditConfig;

const GENESIS_HASH: &str = "genesis";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainVerifyReport {
    pub total_lines: usize,
    pub verified_lines: usize,
    pub legacy_lines: usize,
    pub head_hash: Option<String>,
    pub errors: Vec<String>,
}

impl ChainVerifyReport {
    pub fn is_ok(&self) -> bool {
        self.errors.is_empty()
    }
}

#[derive(Debug, Serialize)]
pub struct Record {
    pub ts: u64,
    pub action: String,
    pub mode: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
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
    append_with_lock_timeout(config, record, std::time::Duration::from_secs(2))
}

fn append_with_lock_timeout(
    config: &AuditConfig,
    record: &Record,
    timeout: std::time::Duration,
) -> Result<()> {
    let path = resolve_path(&config.path);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("cannot create audit directory {}", parent.display()))?;
    }
    // Fail closed if the OS kernel lock cannot be acquired — never append an unlocked hash entry.
    let mut lock_os = path.as_os_str().to_os_string();
    lock_os.push(".lock");
    let _lock = KernelFileLock::acquire_until(
        Path::new(&lock_os),
        std::time::Instant::now() + timeout,
        std::time::Duration::from_millis(5),
    )
    .with_context(|| format!("failed to acquire audit lock for {}", path.display()))?;
    let prev_hash = last_entry_hash(&path).unwrap_or_else(|| GENESIS_HASH.to_string());
    let mut obj = match serde_json::to_value(record)? {
        Value::Object(m) => m,
        _ => serde_json::Map::new(),
    };
    let hash = compute_entry_hash(&obj, &prev_hash);
    obj.insert("prev_hash".to_string(), Value::String(prev_hash));
    obj.insert("hash".to_string(), Value::String(hash));

    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
        .with_context(|| format!("cannot open audit log {}", path.display()))?;
    let line = serde_json::to_string(&Value::Object(obj))?;
    writeln!(file, "{line}")
        .with_context(|| format!("cannot write audit log {}", path.display()))?;
    file.flush()
        .with_context(|| format!("cannot flush audit log {}", path.display()))?;
    prune_jsonl(&path, config.max_days, config.max_mb)?;
    Ok(())
}

/// Cross-platform OS kernel exclusive file lock (`flock` on Unix / `LockFileEx` on Windows).
/// Automatically released by the OS kernel on drop or abrupt process termination (`SIGKILL`).
pub(crate) struct KernelFileLock(fs::File);

impl KernelFileLock {
    pub(crate) fn acquire_until(
        lock_path: &Path,
        deadline: std::time::Instant,
        poll: std::time::Duration,
    ) -> Result<Self> {
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(lock_path)
            .with_context(|| format!("cannot open lock file {}", lock_path.display()))?;
        loop {
            match file.try_lock() {
                Ok(()) => return Ok(Self(file)),
                Err(fs::TryLockError::WouldBlock) => {
                    if std::time::Instant::now() >= deadline {
                        anyhow::bail!("timed out waiting for lock {}", lock_path.display());
                    }
                    std::thread::sleep(poll);
                }
                Err(fs::TryLockError::Error(err)) => {
                    return Err(err)
                        .with_context(|| format!("cannot lock {}", lock_path.display()));
                }
            }
        }
    }
}

impl Drop for KernelFileLock {
    fn drop(&mut self) {
        let _ = self.0.unlock();
    }
}

/// Read the `hash` of the last non-empty JSONL entry in O(1) using `SeekFrom::End`,
/// falling back to a full scan only if the last line exceeds 8 KiB.
fn last_entry_hash(path: &Path) -> Option<String> {
    let last = read_last_nonempty_line(path)?;
    serde_json::from_str::<Value>(&last)
        .ok()?
        .get("hash")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

fn read_last_nonempty_line(path: &Path) -> Option<String> {
    const TAIL_WINDOW: u64 = 8192;
    let mut file = fs::File::open(path).ok()?;
    let len = file.metadata().ok()?.len();
    if len == 0 {
        return None;
    }
    let start = len.saturating_sub(TAIL_WINDOW);
    file.seek(SeekFrom::Start(start)).ok()?;
    let mut buf = Vec::new();
    file.read_to_end(&mut buf).ok()?;
    let text = String::from_utf8_lossy(&buf);
    let trimmed = text.trim_end_matches(['\n', '\r']);
    if trimmed.is_empty() {
        return tail(path, 1).ok()?.pop();
    }
    if start == 0 {
        return trimmed
            .lines()
            .rev()
            .find(|l| !l.trim().is_empty())
            .map(str::to_string);
    }
    // If there is a newline inside the window, everything after the last newline is a complete line.
    if let Some(pos) = trimmed.rfind('\n') {
        let candidate = trimmed[pos + 1..].trim();
        if !candidate.is_empty() {
            return Some(candidate.to_string());
        }
    }
    // Fallback for single lines longer than 8 KiB.
    tail(path, 1).ok()?.pop()
}

fn compute_entry_hash(obj: &serde_json::Map<String, Value>, prev_hash: &str) -> String {
    let mut fields = vec![
        Value::String(prev_hash.to_string()),
        obj.get("ts").cloned().unwrap_or(Value::Null),
        obj.get("action").cloned().unwrap_or(Value::Null),
        obj.get("mode").cloned().unwrap_or(Value::Null),
        obj.get("source").cloned().unwrap_or(Value::Null),
        obj.get("agent").cloned().unwrap_or(Value::Null),
        obj.get("tool").cloned().unwrap_or(Value::Null),
        obj.get("latency_ms").cloned().unwrap_or(Value::Null),
        obj.get("rule").cloned().unwrap_or(Value::Null),
        obj.get("reason").cloned().unwrap_or(Value::Null),
        obj.get("command").cloned().unwrap_or(Value::Null),
    ];
    // Append `request_id` only when present so v0.8-v1.2 entries remain 100% verifiable.
    if let Some(req_id) = obj.get("request_id") {
        fields.push(req_id.clone());
    }
    let canonical = Value::Array(fields).to_string();
    sha256_hex(canonical.as_bytes())
}

/// Verify the SHA-256 hash chain across `audit.jsonl`.
/// Pre-v0.8.0 legacy entries without `hash` are counted cleanly; once a hashed entry appears,
/// every subsequent entry must carry a valid linked `prev_hash` and matching `hash`.
pub fn verify_chain(path: &Path) -> Result<ChainVerifyReport> {
    if !path.exists() {
        return Ok(ChainVerifyReport {
            total_lines: 0,
            verified_lines: 0,
            legacy_lines: 0,
            head_hash: None,
            errors: Vec::new(),
        });
    }
    let content = fs::read_to_string(path)
        .with_context(|| format!("cannot read audit log {}", path.display()))?;
    let mut report = ChainVerifyReport {
        total_lines: 0,
        verified_lines: 0,
        legacy_lines: 0,
        head_hash: None,
        errors: Vec::new(),
    };
    let mut expected_prev: Option<String> = None;

    for (idx, line) in content.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        report.total_lines += 1;
        let line_no = idx + 1;
        let Ok(Value::Object(obj)) = serde_json::from_str::<Value>(line) else {
            report.errors.push(format!("line {line_no}: invalid JSON"));
            continue;
        };
        let hash = obj.get("hash").and_then(Value::as_str);
        let prev = obj.get("prev_hash").and_then(Value::as_str);
        match (hash, prev) {
            (None, None) => {
                if expected_prev.is_some() {
                    report.errors.push(format!(
                        "line {line_no}: unhashed entry appeared after hash chain started"
                    ));
                } else {
                    report.legacy_lines += 1;
                }
            }
            (Some(got_hash), Some(got_prev)) => {
                let recomputed = compute_entry_hash(&obj, got_prev);
                if got_hash != recomputed {
                    report
                        .errors
                        .push(format!("line {line_no}: tampered payload (hash mismatch)"));
                } else {
                    report.verified_lines += 1;
                }
                if let Some(exp) = expected_prev.as_deref() {
                    if got_prev != exp {
                        report.errors.push(format!(
                            "line {line_no}: broken chain (prev_hash mismatch — entry deleted or reordered)"
                        ));
                    }
                    expected_prev = Some(got_hash.to_string());
                } else if got_prev == GENESIS_HASH {
                    expected_prev = Some(got_hash.to_string());
                } else if obj.get("rule").and_then(Value::as_str) == Some("audit-rotate")
                    && got_prev.starts_with("rotated:")
                {
                    let anchor = got_prev.trim_start_matches("rotated:");
                    expected_prev = Some(anchor.to_string());
                } else {
                    report.errors.push(format!(
                        "line {line_no}: chain does not start at genesis or rotation checkpoint (possible head truncation)"
                    ));
                    expected_prev = Some(got_hash.to_string());
                }
            }
            _ => {
                report.errors.push(format!(
                    "line {line_no}: incomplete hash chain metadata (missing hash or prev_hash)"
                ));
            }
        }
    }
    report.head_hash = expected_prev;
    Ok(report)
}

/// Pure-Rust FIPS 180-4 SHA-256 hex digest (zero external crates).
pub fn sha256_hex(data: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut buf = data.to_vec();
    buf.push(0x80);
    while (buf.len() % 64) != 56 {
        buf.push(0);
    }
    buf.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in buf.as_chunks::<64>().0 {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        let next = [a, b, c, d, e, f, g, hh];
        for i in 0..8 {
            h[i] = h[i].wrapping_add(next[i]);
        }
    }
    let mut out = String::with_capacity(64);
    for word in h {
        use std::fmt::Write as _;
        let _ = write!(out, "{word:08x}");
    }
    out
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

    // If pruning removed earlier hashed entries from a hash-chained audit log, prepend a signed
    // rotation checkpoint so `verify_chain` can distinguish legitimate rotation from head truncation.
    let mut final_lines: Vec<String> = Vec::with_capacity(kept.len() + 1);
    if kept.len() < lines.len() {
        if let Some(first_kept) = kept.first() {
            if let Ok(Value::Object(first_obj)) = serde_json::from_str::<Value>(first_kept) {
                let first_is_hashed = first_obj.get("hash").and_then(Value::as_str).is_some();
                let first_prev = first_obj.get("prev_hash").and_then(Value::as_str);
                let first_is_checkpoint =
                    first_obj.get("rule").and_then(Value::as_str) == Some("audit-rotate");
                if first_is_hashed && !first_is_checkpoint {
                    if let Some(anchor) = first_prev {
                        if anchor != GENESIS_HASH && !anchor.starts_with("rotated:") {
                            let rot_prev = format!("rotated:{anchor}");
                            let mut cp = serde_json::Map::new();
                            cp.insert("ts".to_string(), json!(now_unix()));
                            cp.insert("action".to_string(), json!("rotate"));
                            cp.insert("mode".to_string(), json!("system"));
                            cp.insert("source".to_string(), json!("audit"));
                            cp.insert("rule".to_string(), json!("audit-rotate"));
                            cp.insert("reason".to_string(), json!("pruned older audit entries"));
                            let cp_hash = compute_entry_hash(&cp, &rot_prev);
                            cp.insert("prev_hash".to_string(), json!(rot_prev));
                            cp.insert("hash".to_string(), json!(cp_hash));
                            if let Ok(line) = serde_json::to_string(&Value::Object(cp)) {
                                final_lines.push(line);
                            }
                        }
                    }
                }
            }
        }
    }
    final_lines.extend(kept.into_iter().map(str::to_string));

    let mut rewritten = final_lines.join("\n");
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

/// Return the last `limit` non-empty lines by seeking backwards from EOF in bounded chunks.
/// Reads O(`limit`) bytes (~24 KiB for circuit-breaker checks) even when `audit.jsonl` is 20+ MiB.
pub fn tail(path: &Path, limit: usize) -> Result<Vec<String>> {
    if limit == 0 || !path.exists() {
        return Ok(Vec::new());
    }
    let mut file = fs::File::open(path)
        .with_context(|| format!("cannot open audit log {}", path.display()))?;
    let len = file
        .metadata()
        .with_context(|| format!("cannot stat audit log {}", path.display()))?
        .len();
    if len == 0 {
        return Ok(Vec::new());
    }

    let mut window = (limit as u64).saturating_mul(512).clamp(16_384, 262_144);
    loop {
        let start = len.saturating_sub(window);
        file.seek(SeekFrom::Start(start))
            .with_context(|| format!("cannot seek audit log {}", path.display()))?;
        let to_read = (len - start) as usize;
        let mut buf = Vec::with_capacity(to_read);
        Read::by_ref(&mut file)
            .take(to_read as u64)
            .read_to_end(&mut buf)
            .with_context(|| format!("cannot read audit log {}", path.display()))?;

        let text = String::from_utf8_lossy(&buf);
        // When starting mid-file, drop the first partial line before the first newline.
        let slice = if start > 0 {
            match text.find('\n') {
                Some(idx) => &text[idx + 1..],
                None => "",
            }
        } else {
            &text
        };

        let mut lines: Vec<&str> = slice
            .lines()
            .filter(|line| !line.trim().is_empty())
            .collect();
        if lines.len() >= limit || start == 0 {
            if lines.len() > limit {
                lines = lines.split_off(lines.len() - limit);
            }
            return Ok(lines.into_iter().map(str::to_string).collect());
        }
        window = window.saturating_mul(2).min(len);
    }
}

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

    #[test]
    fn sha256_matches_standard_vector_and_chain_detects_tampering() {
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        let path = temp_file("chain.jsonl");
        let cfg = AuditConfig {
            path: path.clone(),
            max_days: 30,
            max_mb: 20,
            fail_closed: false,
        };
        for (i, cmd) in ["ls -la", "rm -rf /", "git status"].iter().enumerate() {
            append(
                &cfg,
                &Record {
                    ts: now_unix() + i as u64,
                    action: if i == 1 { "block" } else { "allow" }.to_string(),
                    mode: "enforce".to_string(),
                    request_id: Some(format!("req_{i}")),
                    source: Some("hook".to_string()),
                    agent: Some("claude".to_string()),
                    tool: Some("Bash".to_string()),
                    latency_ms: Some(1),
                    rule: None,
                    reason: None,
                    command: Some((*cmd).to_string()),
                },
            )
            .unwrap();
        }
        let ok_rep = verify_chain(&path).unwrap();
        assert!(ok_rep.is_ok(), "errors: {:?}", ok_rep.errors);
        assert_eq!(ok_rep.verified_lines, 3);

        // Tamper line 2 (`block` -> `allow`): chain verifier must catch it.
        let tampered = fs::read_to_string(&path)
            .unwrap()
            .replace("rm -rf /", "echo ok");
        fs::write(&path, tampered).unwrap();
        let bad_rep = verify_chain(&path).unwrap();
        assert!(!bad_rep.is_ok());
        assert!(bad_rep
            .errors
            .iter()
            .any(|e| e.contains("tampered payload")));

        let _ = fs::remove_file(&path);
    }

    #[test]
    fn verify_chain_detects_head_truncation_and_accepts_legitimate_prune_checkpoint() {
        let path = temp_file("head-trunc.jsonl");
        let cfg = AuditConfig {
            path: path.clone(),
            max_days: 30,
            max_mb: 20,
            fail_closed: false,
        };
        let now = now_unix();
        for (i, age_days) in [40u64, 40, 0, 0].iter().enumerate() {
            append(
                &cfg,
                &Record {
                    ts: now.saturating_sub(age_days * 86_400) + i as u64,
                    action: "allow".to_string(),
                    mode: "enforce".to_string(),
                    request_id: Some(format!("req_ht_{i}")),
                    source: Some("hook".to_string()),
                    agent: Some("claude".to_string()),
                    tool: Some("Bash".to_string()),
                    latency_ms: Some(1),
                    rule: None,
                    reason: None,
                    command: Some(format!("echo {i}")),
                },
            )
            .unwrap();
        }
        // Legitimate age-based prune already ran inside `append`, leaving a signed rotation checkpoint.
        let rep = verify_chain(&path).unwrap();
        assert!(rep.is_ok(), "rotated chain should verify: {:?}", rep.errors);

        // Now simulate an attacker deleting line 1 (the checkpoint) to hide earlier entries.
        let content = fs::read_to_string(&path).unwrap();
        let truncated: String = content.lines().skip(1).map(|l| format!("{l}\n")).collect();
        fs::write(&path, truncated).unwrap();
        let bad = verify_chain(&path).unwrap();
        assert!(!bad.is_ok());
        assert!(
            bad.errors
                .iter()
                .any(|e| e.contains("head truncation") || e.contains("genesis")),
            "errors: {:?}",
            bad.errors
        );
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn append_fails_closed_when_kernel_lock_is_held() {
        let path = temp_file("lock-fail.jsonl");
        let mut lock_os = path.as_os_str().to_os_string();
        lock_os.push(".lock");
        let held = KernelFileLock::acquire_until(
            Path::new(&lock_os),
            std::time::Instant::now() + std::time::Duration::from_secs(1),
            std::time::Duration::from_millis(5),
        )
        .unwrap();

        let cfg = AuditConfig {
            path: path.clone(),
            max_days: 30,
            max_mb: 20,
            fail_closed: false,
        };
        let res = append_with_lock_timeout(
            &cfg,
            &Record {
                ts: now_unix(),
                action: "block".to_string(),
                mode: "enforce".to_string(),
                request_id: Some("req_locked".to_string()),
                source: Some("hook".to_string()),
                agent: Some("claude".to_string()),
                tool: Some("Bash".to_string()),
                latency_ms: Some(1),
                rule: Some("test".to_string()),
                reason: None,
                command: Some("rm -rf /".to_string()),
            },
            std::time::Duration::from_millis(30),
        );
        assert!(res.is_err(), "must fail closed instead of writing unlocked");
        assert!(
            !path.exists(),
            "must not create/write audit log without lock"
        );

        drop(held);
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(Path::new(&lock_os));
    }

    #[test]
    fn parallel_audit_appends_preserve_hash_chain() {
        let path = std::env::temp_dir().join(format!(
            "agent-gate-chain-par-{}-{}.jsonl",
            now_unix(),
            std::process::id()
        ));
        let cfg = AuditConfig {
            path: path.clone(),
            max_days: 30,
            max_mb: 20,
            fail_closed: false,
        };
        let handles: Vec<_> = (0..6)
            .map(|tid| {
                let c = cfg.clone();
                std::thread::spawn(move || {
                    for i in 0..5 {
                        append(
                            &c,
                            &Record {
                                ts: now_unix(),
                                action: "allow".to_string(),
                                mode: "enforce".to_string(),
                                request_id: Some(format!("req_par_{tid}_{i}")),
                                source: Some("hook".to_string()),
                                agent: Some("claude".to_string()),
                                tool: Some("Bash".to_string()),
                                latency_ms: Some(1),
                                rule: None,
                                reason: None,
                                command: Some(format!("echo t{tid}-{i}")),
                            },
                        )
                        .unwrap();
                    }
                })
            })
            .collect();
        for h in handles {
            h.join().unwrap();
        }
        let rep = verify_chain(&path).unwrap();
        assert!(rep.is_ok(), "errors: {:?}", rep.errors);
        assert_eq!(rep.verified_lines, 30);
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn last_entry_hash_reads_large_audit_log_via_tail_seek() {
        let path = temp_file("large-tail.jsonl");
        let cfg = AuditConfig {
            path: path.clone(),
            max_days: 30,
            max_mb: 20,
            fail_closed: false,
        };
        // Write > 16 KiB of chained entries so `read_last_nonempty_line` exercises `SeekFrom::Start`.
        let pad = "x".repeat(400);
        for i in 0..50 {
            append(
                &cfg,
                &Record {
                    ts: now_unix() + i as u64,
                    action: "allow".to_string(),
                    mode: "enforce".to_string(),
                    request_id: Some(format!("req_big_{i}")),
                    source: Some("hook".to_string()),
                    agent: Some("claude".to_string()),
                    tool: Some("Bash".to_string()),
                    latency_ms: Some(1),
                    rule: None,
                    reason: None,
                    command: Some(format!("echo {i} {pad}")),
                },
            )
            .unwrap();
        }
        assert!(fs::metadata(&path).unwrap().len() > 16_384);
        let rep = verify_chain(&path).unwrap();
        assert!(rep.is_ok(), "errors: {:?}", rep.errors);
        assert_eq!(rep.verified_lines, 50);
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn tail_reads_exact_last_n_lines_across_large_file_via_reverse_seek() {
        let path = temp_file("tail-large.jsonl");
        let pad = "x".repeat(400);
        let mut content = String::new();
        for i in 0..250 {
            content.push_str(&format!("line-{i:04}-{pad}\n"));
        }
        fs::write(&path, &content).unwrap();
        assert!(fs::metadata(&path).unwrap().len() > 100_000);

        let last_5 = tail(&path, 5).unwrap();
        assert_eq!(last_5.len(), 5);
        assert!(last_5[0].starts_with("line-0245-"));
        assert!(last_5[4].starts_with("line-0249-"));

        // Requesting more than window size doubles window cleanly and returns exact count.
        let last_120 = tail(&path, 120).unwrap();
        assert_eq!(last_120.len(), 120);
        assert!(last_120[0].starts_with("line-0130-"));
        assert!(last_120[119].starts_with("line-0249-"));

        // Requesting more than total lines returns all 250 lines cleanly.
        let all = tail(&path, 500).unwrap();
        assert_eq!(all.len(), 250);
        assert!(all[0].starts_with("line-0000-"));

        let _ = fs::remove_file(&path);
    }
}
