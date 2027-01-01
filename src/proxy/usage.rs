//! Token usage extraction (JSON + incremental SSE), token budget enforcement, and idle detection.

use std::path::Path;

use serde_json::Value;

use crate::config::TrafficConfig;
use crate::{audit, traffic};

#[derive(Default)]
pub(super) struct SseUsageAccumulator {
    pending: Vec<u8>,
    model: Option<String>,
    input_tokens: u64,
    output_tokens: u64,
    cache_tokens: u64,
}

impl SseUsageAccumulator {
    pub(super) fn push(&mut self, chunk: &[u8]) {
        self.pending.extend_from_slice(chunk);
        while let Some(pos) = self.pending.iter().position(|&b| b == b'\n') {
            let line = String::from_utf8_lossy(&self.pending[..pos]).into_owned();
            self.pending.drain(..=pos);
            self.process_line(&line);
        }
        // Cap unbounded non-newline binary lines just in case.
        if self.pending.len() > 256 * 1024 {
            self.pending.clear();
        }
    }

    fn process_line(&mut self, line: &str) {
        let Some(json_str) = line
            .trim_end_matches('\r')
            .strip_prefix("data:")
            .map(str::trim)
        else {
            return;
        };
        if json_str.is_empty() || json_str == "[DONE]" {
            return;
        }
        if let Ok(v) = serde_json::from_str::<Value>(json_str) {
            let (m, i, o, c) = extract_usage_from_value(&v);
            if self.model.is_none() {
                self.model = m;
            }
            self.input_tokens = self.input_tokens.max(i);
            self.output_tokens = self.output_tokens.max(o);
            self.cache_tokens = self.cache_tokens.max(c);
        }
    }

    pub(super) fn finish(mut self) -> (Option<String>, u64, u64, u64) {
        if !self.pending.is_empty() {
            let line = String::from_utf8_lossy(&self.pending).into_owned();
            self.process_line(&line);
        }
        (
            self.model,
            self.input_tokens,
            self.output_tokens,
            self.cache_tokens,
        )
    }
}

/// Deterministic USD cost estimator per 1M tokens (local/Ollama = $0; unknown cloud uses $3/$15).
pub fn estimate_usd_cost(provider: &str, model: &str, input: u64, output: u64, cache: u64) -> f64 {
    let (p, m) = (provider.to_ascii_lowercase(), model.to_ascii_lowercase());
    if p == "ollama" || m.contains("ollama") || m.contains("local") || m.contains("llama") {
        return 0.0;
    }
    let (in_r, out_r, c_r) = match () {
        _ if m.contains("opus") => (15.0, 75.0, 1.5),
        _ if m.contains("sonnet") => (3.0, 15.0, 0.3),
        _ if m.contains("haiku") => (0.8, 4.0, 0.08),
        _ if m.contains("gpt-4o-mini") || m.contains("o3-mini") || m.contains("o4-mini") => {
            (0.6, 2.4, 0.15)
        }
        _ if m.contains("gpt-5")
            || m.contains("gpt-4o")
            || m.contains("o1")
            || m.contains("o3") =>
        {
            (2.5, 10.0, 0.625)
        }
        _ if m.contains("gemini") && m.contains("flash") => (0.15, 0.6, 0.04),
        _ if m.contains("gemini") => (1.25, 10.0, 0.31),
        _ if m.contains("deepseek") => (0.27, 1.1, 0.07),
        _ => (3.0, 15.0, 0.3),
    };
    (input as f64 * in_r + output as f64 * out_r + cache as f64 * c_r) / 1_000_000.0
}

/// Enforce optional hourly/daily token and USD cost ceilings (OWASP ASI10) before forwarding upstream.
pub fn check_token_budget(cfg: &TrafficConfig, now: u64) -> Option<String> {
    if cfg.hourly_usd_limit.is_nan()
        || cfg.daily_usd_limit.is_nan()
        || cfg.hourly_usd_limit < 0.0
        || cfg.daily_usd_limit < 0.0
    {
        return Some("invalid negative or NaN USD cost limit (blocking fail-closed)".to_string());
    }
    let has_usd_cap = cfg.hourly_usd_limit > 0.0 || cfg.daily_usd_limit > 0.0;
    if cfg.hourly_token_limit == 0 && cfg.daily_token_limit == 0 && !has_usd_cap {
        return None;
    }
    let records = traffic::load_jsonl(&audit::resolve_path(&cfg.path));
    let w = traffic::summarize_windows(&records, now);
    if cfg.hourly_token_limit > 0 && w.tokens_1h >= cfg.hourly_token_limit {
        return Some(format!(
            "hourly token budget exceeded ({} / {} tokens in last 1h)",
            w.tokens_1h, cfg.hourly_token_limit
        ));
    }
    if cfg.daily_token_limit > 0 && w.tokens_24h >= cfg.daily_token_limit {
        return Some(format!(
            "daily token budget exceeded ({} / {} tokens in last 24h)",
            w.tokens_24h, cfg.daily_token_limit
        ));
    }
    if cfg.hourly_usd_limit > 0.0 && w.usd_1h >= cfg.hourly_usd_limit {
        return Some(format!(
            "hourly USD cost cap exceeded (${:.4} / ${:.2} in last 1h)",
            w.usd_1h, cfg.hourly_usd_limit
        ));
    }
    if cfg.daily_usd_limit > 0.0 && w.usd_24h >= cfg.daily_usd_limit {
        return Some(format!(
            "daily USD cost cap exceeded (${:.4} / ${:.2} in last 24h)",
            w.usd_24h, cfg.daily_usd_limit
        ));
    }
    None
}

/// Extract `(model, input_tokens, output_tokens, cache_tokens)` from JSON or SSE response bodies.
pub fn extract_usage(body: &[u8]) -> (Option<String>, u64, u64, u64) {
    if let Ok(v) = serde_json::from_slice::<Value>(body) {
        return extract_usage_from_value(&v);
    }
    // SSE stream: parse every `data: {...}` line and keep the highest token counts observed.
    let text = String::from_utf8_lossy(body);
    let mut model: Option<String> = None;
    let mut inp = 0u64;
    let mut out = 0u64;
    let mut cache = 0u64;
    for line in text.lines() {
        let Some(json_str) = line.strip_prefix("data:").map(str::trim) else {
            continue;
        };
        if json_str.is_empty() || json_str == "[DONE]" {
            continue;
        }
        if let Ok(v) = serde_json::from_str::<Value>(json_str) {
            let (m, i, o, c) = extract_usage_from_value(&v);
            if model.is_none() {
                model = m;
            }
            inp = inp.max(i);
            out = out.max(o);
            cache = cache.max(c);
        }
    }
    (model, inp, out, cache)
}

fn extract_usage_from_value(v: &Value) -> (Option<String>, u64, u64, u64) {
    let model = v
        .get("model")
        .or_else(|| v.pointer("/message/model"))
        .or_else(|| v.get("modelVersion"))
        .and_then(Value::as_str)
        .map(str::to_string);

    // Anthropic / OpenAI / DeepSeek / OpenRouter standard `usage`
    let u = v
        .get("usage")
        .or_else(|| v.pointer("/message/usage"))
        .or_else(|| v.get("usageMetadata"));
    if let Some(u) = u {
        let inp = u
            .get("input_tokens")
            .or_else(|| u.get("prompt_tokens"))
            .or_else(|| u.get("promptTokenCount"))
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let out = u
            .get("output_tokens")
            .or_else(|| u.get("completion_tokens"))
            .or_else(|| u.get("candidatesTokenCount"))
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let cache = u
            .get("cache_read_input_tokens")
            .or_else(|| u.pointer("/prompt_tokens_details/cached_tokens"))
            .or_else(|| u.get("cachedContentTokenCount"))
            .and_then(Value::as_u64)
            .unwrap_or(0)
            .saturating_add(
                u.get("cache_creation_input_tokens")
                    .and_then(Value::as_u64)
                    .unwrap_or(0),
            );
        return (model, inp, out, cache);
    }

    // Ollama native response (`prompt_eval_count` / `eval_count`)
    let ollama_in = v
        .get("prompt_eval_count")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let ollama_out = v.get("eval_count").and_then(Value::as_u64).unwrap_or(0);
    (model, ollama_in, ollama_out, 0)
}

pub(super) fn is_idle_background(audit_path: &Path, now: u64, idle_mins: u32) -> bool {
    if idle_mins == 0 {
        return false;
    }
    let resolved = audit::resolve_path(audit_path);
    let Ok(lines) = audit::tail(&resolved, 1) else {
        return false;
    };
    let Some(last) = lines.last() else {
        return false;
    };
    let Some(last_ts) = serde_json::from_str::<Value>(last)
        .ok()
        .and_then(|v| v.get("ts").and_then(Value::as_u64))
    else {
        return false;
    };
    now.saturating_sub(last_ts) > u64::from(idle_mins) * 60
}
