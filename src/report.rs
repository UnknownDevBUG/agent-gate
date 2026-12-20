//! Audit & token usage report exporter (`agent-gate report --format text|json|csv --window 24h`).
//!
//! Zero external crates: generates compact human tables, structured JSON, or RFC-4180 CSV
//! containing strictly redacted metadata and token counts (never raw prompts or API keys).

use std::collections::BTreeMap;
use std::path::Path;

use anyhow::{bail, Result};
use serde::Serialize;

use crate::config::Config;
use crate::{audit, traffic, tui};

#[derive(Debug, Clone, Serialize)]
pub struct AgentReportRow {
    pub agent: String,
    pub guard_events: usize,
    pub guard_blocks: usize,
    pub guard_asks: usize,
    pub api_calls: usize,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub cache_tokens: u64,
    pub total_tokens: u64,
    pub bg_calls: usize,
    pub bg_tokens: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct ExportReport {
    pub generated_at: String,
    pub window: String,
    pub total_guard_events: usize,
    pub total_blocks: usize,
    pub total_asks: usize,
    pub total_api_calls: usize,
    pub total_tokens: u64,
    pub bg_calls: usize,
    pub bg_tokens: u64,
    pub by_agent: Vec<AgentReportRow>,
}

pub fn run(policy_path: &Path, format: &str, window: &str) -> Result<()> {
    let cutoff = window_cutoff(window, audit::now_unix())?;
    let cfg = crate::load_config(policy_path).unwrap_or_default();
    let report = build_report(&cfg, window, cutoff);
    match format.to_ascii_lowercase().as_str() {
        "text" | "table" => print_text(&report),
        "json" => println!("{}", serde_json::to_string_pretty(&report)?),
        "csv" => print!("{}", render_csv(&report)),
        other => bail!("invalid format '{other}' (expected 'text', 'json', or 'csv')"),
    }
    Ok(())
}

fn window_cutoff(window: &str, now: u64) -> Result<Option<u64>> {
    match window.to_ascii_lowercase().as_str() {
        "1h" => Ok(Some(now.saturating_sub(3_600))),
        "24h" | "1d" => Ok(Some(now.saturating_sub(86_400))),
        "7d" => Ok(Some(now.saturating_sub(7 * 86_400))),
        "30d" => Ok(Some(now.saturating_sub(30 * 86_400))),
        "all" => Ok(None),
        other => bail!("invalid window '{other}' (expected '1h', '24h', '7d', '30d', or 'all')"),
    }
}

pub fn build_report(cfg: &Config, window: &str, cutoff: Option<u64>) -> ExportReport {
    let audit_path = audit::resolve_path(&cfg.audit.path);
    let all_guard = tui::load(&audit_path);
    let audit_ts: Vec<u64> = all_guard.iter().map(|e| e.ts).collect();
    let all_traffic = traffic::load_all(&cfg.traffic, &audit_ts, true);

    let guard: Vec<&tui::Entry> = all_guard
        .iter()
        .filter(|e| cutoff.map_or(true, |c| e.ts >= c))
        .collect();
    let traff: Vec<&traffic::TrafficRecord> = all_traffic
        .iter()
        .filter(|r| cutoff.map_or(true, |c| r.ts >= c))
        .collect();

    let mut map: BTreeMap<String, AgentReportRow> = BTreeMap::new();
    for e in &guard {
        let row = map
            .entry(e.agent.clone())
            .or_insert_with(|| empty_row(&e.agent));
        row.guard_events += 1;
        if e.action == "block" {
            row.guard_blocks += 1;
        } else if e.action == "ask" || e.action == "warn" {
            row.guard_asks += 1;
        }
    }
    for r in &traff {
        let row = map
            .entry(r.agent.clone())
            .or_insert_with(|| empty_row(&r.agent));
        let tok = r.total_tokens();
        row.api_calls += 1;
        row.input_tokens = row.input_tokens.saturating_add(r.input_tokens);
        row.output_tokens = row.output_tokens.saturating_add(r.output_tokens);
        row.cache_tokens = row.cache_tokens.saturating_add(r.cache_tokens);
        row.total_tokens = row.total_tokens.saturating_add(tok);
        if r.background {
            row.bg_calls += 1;
            row.bg_tokens = row.bg_tokens.saturating_add(tok);
        }
    }

    let mut by_agent: Vec<AgentReportRow> = map.into_values().collect();
    by_agent.sort_by(|a, b| {
        b.total_tokens
            .cmp(&a.total_tokens)
            .then_with(|| b.guard_events.cmp(&a.guard_events))
            .then_with(|| a.agent.cmp(&b.agent))
    });

    ExportReport {
        generated_at: audit::format_ts(audit::now_unix()),
        window: window.to_string(),
        total_guard_events: guard.len(),
        total_blocks: guard.iter().filter(|e| e.action == "block").count(),
        total_asks: guard
            .iter()
            .filter(|e| e.action == "ask" || e.action == "warn")
            .count(),
        total_api_calls: traff.len(),
        total_tokens: traff.iter().map(|r| r.total_tokens()).sum(),
        bg_calls: traff.iter().filter(|r| r.background).count(),
        bg_tokens: traff
            .iter()
            .filter(|r| r.background)
            .map(|r| r.total_tokens())
            .sum(),
        by_agent,
    }
}

fn empty_row(agent: &str) -> AgentReportRow {
    AgentReportRow {
        agent: agent.to_string(),
        guard_events: 0,
        guard_blocks: 0,
        guard_asks: 0,
        api_calls: 0,
        input_tokens: 0,
        output_tokens: 0,
        cache_tokens: 0,
        total_tokens: 0,
        bg_calls: 0,
        bg_tokens: 0,
    }
}

fn print_text(r: &ExportReport) {
    println!(
        "agent-gate report (window: {}, generated: {})\n",
        r.window, r.generated_at
    );
    println!(
        "guard:   {} events ({} block, {} ask/warn)",
        r.total_guard_events, r.total_blocks, r.total_asks
    );
    println!(
        "traffic: {} calls, {} tokens ({} BG calls / {} BG tokens)\n",
        r.total_api_calls,
        traffic::format_tokens(r.total_tokens),
        r.bg_calls,
        traffic::format_tokens(r.bg_tokens)
    );
    if r.by_agent.is_empty() {
        println!("(no activity recorded in window '{}')", r.window);
        return;
    }
    println!(
        "{:<12} {:>6} {:>5} {:>6} {:>10} {:>6}",
        "AGENT", "GUARD", "BLK", "CALLS", "TOKENS", "BG"
    );
    for row in &r.by_agent {
        println!(
            "{:<12} {:>6} {:>5} {:>6} {:>10} {:>6}",
            row.agent,
            row.guard_events,
            row.guard_blocks,
            row.api_calls,
            traffic::format_tokens(row.total_tokens),
            row.bg_calls
        );
    }
}

pub fn render_csv(r: &ExportReport) -> String {
    let mut out = String::from(
        "agent,guard_events,guard_blocks,guard_asks,api_calls,input_tokens,output_tokens,cache_tokens,total_tokens,bg_calls,bg_tokens\n",
    );
    for row in &r.by_agent {
        out.push_str(&format!(
            "{},{},{},{},{},{},{},{},{},{},{}\n",
            csv_escape(&row.agent),
            row.guard_events,
            row.guard_blocks,
            row.guard_asks,
            row.api_calls,
            row.input_tokens,
            row.output_tokens,
            row.cache_tokens,
            row.total_tokens,
            row.bg_calls,
            row.bg_tokens
        ));
    }
    out
}

fn csv_escape(s: &str) -> String {
    if s.contains(',') || s.contains('"') || s.contains('\n') {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn csv_escapes_commas_and_quotes_cleanly() {
        let rep = ExportReport {
            generated_at: "2026-12-20 00:00:00Z".to_string(),
            window: "24h".to_string(),
            total_guard_events: 2,
            total_blocks: 1,
            total_asks: 0,
            total_api_calls: 1,
            total_tokens: 500,
            bg_calls: 0,
            bg_tokens: 0,
            by_agent: vec![AgentReportRow {
                agent: "my,\"agent\"".to_string(),
                guard_events: 2,
                guard_blocks: 1,
                guard_asks: 0,
                api_calls: 1,
                input_tokens: 400,
                output_tokens: 100,
                cache_tokens: 0,
                total_tokens: 500,
                bg_calls: 0,
                bg_tokens: 0,
            }],
        };
        let csv = render_csv(&rep);
        assert!(csv.contains("\"my,\"\"agent\"\"\",2,1,0,1,400,100,0,500,0,0"));
    }
}
