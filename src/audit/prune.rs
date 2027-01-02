//! Atomic JSONL log pruning (with hash-chain rotation checkpoint) and O(1) reverse-seek `tail`.

use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use serde_json::{json, Value};

use super::{compute_entry_hash, now_unix, GENESIS_HASH};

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
