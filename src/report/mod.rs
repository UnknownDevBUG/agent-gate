//! Security audit & token usage report exporter (`agent-gate report`).

mod render;

use render::export_pdf_via_browser;
pub use render::{render_csv, render_markdown, render_sarif, render_text};

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use anyhow::{bail, Context, Result};
use serde::Serialize;

use crate::config::Config;
use crate::doctor::{AgentBom, CheckItem, DoctorReport};
use crate::impact::{self, ImpactSeverity, PostureAssessment};
use crate::{audit, doctor, report_html, traffic, tui};

#[derive(Debug, Clone)]
pub struct ReportOptions<'a> {
    pub format: &'a str,
    pub window: &'a str,
    pub output: Option<&'a Path>,
    pub pdf: Option<&'a Path>,
}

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
pub struct AuditChainSummary {
    pub verified: bool,
    pub total_lines: usize,
    pub verified_lines: usize,
    pub legacy_lines: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub root_sha256: Option<String>,
    pub errors: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct IncidentRow {
    pub rule: String,
    pub action: String,
    pub count: usize,
    pub severity: ImpactSeverity,
    pub owasp_id: String,
    pub owasp_title: String,
    pub prevented_blast_radius: String,
    pub remediation: String,
    pub sample_command: String,
    pub last_seen: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct OwaspBucket {
    pub id: String,
    pub title: String,
    pub count: usize,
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
    pub posture: PostureAssessment,
    pub audit_chain: AuditChainSummary,
    pub incidents: Vec<IncidentRow>,
    pub owasp_summary: Vec<OwaspBucket>,
    pub doctor_checks: Vec<CheckItem>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bom: Option<AgentBom>,
}

pub fn generate(policy_path: &Path, window: &str) -> Result<ExportReport> {
    let cutoff = window_cutoff(window, audit::now_unix())?;
    let cfg = crate::load_config(policy_path).unwrap_or_default();
    let doc = doctor::diagnose(policy_path, true).unwrap_or(DoctorReport {
        pass: 0,
        warn: 0,
        fail: 0,
        checks: Vec::new(),
        fixes: None,
        bom: None,
    });
    Ok(build_report(&cfg, &doc, window, cutoff))
}

/// Write a prebuilt report to disk without touching stdout/stderr (safe inside TUI raw mode).
pub fn write_export(report: &ExportReport, format: &str, out_path: &Path) -> Result<()> {
    if let Some(parent) = out_path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)
            .with_context(|| format!("cannot create directory {}", parent.display()))?;
    }
    if format.eq_ignore_ascii_case("pdf") {
        return export_pdf_via_browser(&report_html::render_html(report), out_path);
    }
    let rendered = render_format(report, format)?;
    fs::write(out_path, rendered.as_bytes())
        .with_context(|| format!("cannot write report to {}", out_path.display()))
}

fn render_format(report: &ExportReport, format: &str) -> Result<String> {
    match format.to_ascii_lowercase().as_str() {
        "text" | "table" => Ok(render_text(report)),
        "json" => Ok(format!("{}\n", serde_json::to_string_pretty(report)?)),
        "csv" => Ok(render_csv(report)),
        "md" | "markdown" => Ok(render_markdown(report)),
        "html" => Ok(report_html::render_html(report)),
        "sarif" => Ok(format!("{}\n", render_sarif(report)?)),
        other => bail!(
            "invalid format '{other}' (expected 'text', 'json', 'csv', 'md', 'html', 'sarif', or 'pdf')"
        ),
    }
}

pub fn run(policy_path: &Path, opts: &ReportOptions<'_>) -> Result<()> {
    let report = generate(policy_path, opts.window)?;
    if let Some(pdf_path) = opts.pdf {
        write_export(&report, "pdf", pdf_path)?;
        eprintln!("agent-gate: wrote PDF report to {}", pdf_path.display());
        if opts.output.is_none() && opts.format.eq_ignore_ascii_case("text") {
            return Ok(());
        }
    }
    if let Some(out_path) = opts.output {
        write_export(&report, opts.format, out_path)?;
        eprintln!("agent-gate: wrote report to {}", out_path.display());
    } else {
        print!("{}", render_format(&report, opts.format)?);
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

pub fn build_report(
    cfg: &Config,
    doc: &DoctorReport,
    window: &str,
    cutoff: Option<u64>,
) -> ExportReport {
    let audit_path = audit::resolve_path(&cfg.audit.path);
    let all_guard = tui::load(&audit_path);
    let audit_ts: Vec<u64> = all_guard.iter().map(|e| e.ts).collect();
    let all_traffic = traffic::load_all(&cfg.traffic, &audit_ts, true);

    let chain_rep = audit::verify_chain(&audit_path).unwrap_or(audit::ChainVerifyReport {
        total_lines: 0,
        verified_lines: 0,
        legacy_lines: 0,
        head_hash: None,
        errors: vec!["cannot read audit log for chain verification".to_string()],
    });
    let chain_ok = chain_rep.is_ok();
    let audit_chain = AuditChainSummary {
        verified: chain_ok,
        total_lines: chain_rep.total_lines,
        verified_lines: chain_rep.verified_lines,
        legacy_lines: chain_rep.legacy_lines,
        root_sha256: chain_rep.head_hash,
        errors: chain_rep.errors,
    };

    let guard: Vec<&tui::Entry> = all_guard
        .iter()
        .filter(|e| cutoff.is_none_or(|c| e.ts >= c))
        .collect();
    let traff: Vec<&traffic::TrafficRecord> = all_traffic
        .iter()
        .filter(|r| cutoff.is_none_or(|c| r.ts >= c))
        .collect();

    let by_agent = aggregate_agents(&guard, &traff);
    let (incidents, owasp_summary) = aggregate_incidents(&guard);
    let total_blocks = guard.iter().filter(|e| e.action == "block").count();
    let total_asks = guard
        .iter()
        .filter(|e| e.action == "ask" || e.action == "warn")
        .count();
    let posture = impact::assess_posture(doc, chain_ok, total_blocks + total_asks);

    ExportReport {
        generated_at: audit::format_ts(audit::now_unix()),
        window: window.to_string(),
        total_guard_events: guard.len(),
        total_blocks,
        total_asks,
        total_api_calls: traff.len(),
        total_tokens: traff.iter().map(|r| r.total_tokens()).sum(),
        bg_calls: traff.iter().filter(|r| r.background).count(),
        bg_tokens: traff
            .iter()
            .filter(|r| r.background)
            .map(|r| r.total_tokens())
            .sum(),
        by_agent,
        posture,
        audit_chain,
        incidents,
        owasp_summary,
        doctor_checks: doc.checks.clone(),
        bom: doc.bom.clone(),
    }
}

fn aggregate_agents(
    guard: &[&tui::Entry],
    traff: &[&traffic::TrafficRecord],
) -> Vec<AgentReportRow> {
    let mut map: BTreeMap<String, AgentReportRow> = BTreeMap::new();
    for e in guard {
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
    for r in traff {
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
    by_agent
}

fn aggregate_incidents(guard: &[&tui::Entry]) -> (Vec<IncidentRow>, Vec<OwaspBucket>) {
    let mut grouped: BTreeMap<(String, String), IncidentRow> = BTreeMap::new();
    let mut owasp_counts: BTreeMap<&'static str, usize> = BTreeMap::new();

    for e in guard {
        if !matches!(e.action.as_str(), "block" | "ask" | "warn") {
            continue;
        }
        let rule = if e.rule.is_empty() || e.rule == "-" {
            "policy-rule".to_string()
        } else {
            e.rule.clone()
        };
        let imp = impact::classify_rule(&rule, Some(&e.reason));
        *owasp_counts.entry(imp.owasp_id).or_insert(0) += 1;

        let key = (rule.clone(), e.action.clone());
        let sample = audit::redact(&e.command);
        let ts_str = audit::format_ts(e.ts);
        grouped
            .entry(key)
            .and_modify(|row| {
                row.count += 1;
                if ts_str > row.last_seen {
                    row.last_seen = ts_str.clone();
                    if !sample.is_empty() {
                        row.sample_command = sample.clone();
                    }
                }
            })
            .or_insert_with(|| IncidentRow {
                rule,
                action: e.action.clone(),
                count: 1,
                severity: imp.severity,
                owasp_id: imp.owasp_id.to_string(),
                owasp_title: imp.owasp_title.to_string(),
                prevented_blast_radius: imp.prevented_blast_radius.to_string(),
                remediation: imp.remediation.to_string(),
                sample_command: sample,
                last_seen: ts_str,
            });
    }

    let mut incidents: Vec<IncidentRow> = grouped.into_values().collect();
    incidents.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| b.count.cmp(&a.count))
            .then_with(|| a.rule.cmp(&b.rule))
    });

    let mut owasp_summary: Vec<OwaspBucket> = owasp_counts
        .into_iter()
        .map(|(id, count)| OwaspBucket {
            id: id.to_string(),
            title: impact::owasp_title(id).to_string(),
            count,
        })
        .collect();
    owasp_summary.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.id.cmp(&b.id)));

    (incidents, owasp_summary)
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::impact::PostureAssessment;

    fn sample_report() -> ExportReport {
        ExportReport {
            generated_at: "2026-12-31 00:00:00Z".to_string(),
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
            posture: PostureAssessment {
                grade: "A",
                score: 96,
                label: "Strong",
                summary: "All checks passed".to_string(),
                recommendations: vec![],
            },
            audit_chain: AuditChainSummary {
                verified: true,
                total_lines: 2,
                verified_lines: 2,
                legacy_lines: 0,
                root_sha256: Some("deadbeef".to_string()),
                errors: vec![],
            },
            incidents: vec![IncidentRow {
                rule: "memory-poisoning".to_string(),
                action: "block".to_string(),
                count: 1,
                severity: ImpactSeverity::Critical,
                owasp_id: "ASI06".to_string(),
                owasp_title: "Memory and Context Poisoning".to_string(),
                prevented_blast_radius: "Blocked poisoned CLAUDE.md write".to_string(),
                remediation: "Inspect untrusted source".to_string(),
                sample_command: "CLAUDE.md".to_string(),
                last_seen: "2026-12-31 00:00:00Z".to_string(),
            }],
            owasp_summary: vec![OwaspBucket {
                id: "ASI06".to_string(),
                title: "Memory and Context Poisoning".to_string(),
                count: 1,
            }],
            doctor_checks: vec![],
            bom: None,
        }
    }

    #[test]
    fn csv_escapes_commas_and_quotes_cleanly() {
        let csv = render_csv(&sample_report());
        assert!(csv.contains("\"my,\"\"agent\"\"\",2,1,0,1,400,100,0,500,0,0"));
    }

    #[test]
    fn markdown_and_sarif_reports_contain_owasp_and_valid_schema() {
        let rep = sample_report();
        let md = render_markdown(&rep);
        assert!(md.contains("Posture Grade"));
        assert!(md.contains("`ASI06`"));
        assert!(md.contains("deadbeef"));

        let sarif_str = render_sarif(&rep).unwrap();
        let sarif: serde_json::Value = serde_json::from_str(&sarif_str).unwrap();
        assert_eq!(sarif["version"], "2.1.0");
        assert_eq!(
            sarif["$schema"],
            "https://json.schemastore.org/sarif-2.1.0.json"
        );
        assert_eq!(sarif["runs"][0]["tool"]["driver"]["name"], "agent-gate");
        assert_eq!(sarif["runs"][0]["results"][0]["ruleId"], "memory-poisoning");
        assert_eq!(sarif["runs"][0]["results"][0]["level"], "error");
        assert_eq!(sarif["runs"][0]["properties"]["postureGrade"], "A");
    }
}
