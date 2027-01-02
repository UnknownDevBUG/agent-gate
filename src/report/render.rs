//! Text, CSV, Markdown, SARIF 2.1.0, and headless-browser PDF renderers for `agent-gate report`.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{bail, Context, Result};
use serde_json::json;

use crate::doctor::CheckLevel;
use crate::{audit, traffic};

use super::ExportReport;

pub fn render_text(r: &ExportReport) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "agent-gate report (window: {}, generated: {}, grade: {} {}/100)\n\n",
        r.window, r.generated_at, r.posture.grade, r.posture.score
    ));
    out.push_str(&format!(
        "guard:   {} events ({} block, {} ask/warn)\n",
        r.total_guard_events, r.total_blocks, r.total_asks
    ));
    out.push_str(&format!(
        "traffic: {} calls, {} tokens ({} BG calls / {} BG tokens)\n",
        r.total_api_calls,
        traffic::format_tokens(r.total_tokens),
        r.bg_calls,
        traffic::format_tokens(r.bg_tokens)
    ));
    out.push_str(&format!(
        "chain:   {} ({}/{} verified, root: {})\n\n",
        if r.audit_chain.verified {
            "VERIFIED"
        } else {
            "FAILED"
        },
        r.audit_chain.verified_lines,
        r.audit_chain.total_lines,
        r.audit_chain.root_sha256.as_deref().unwrap_or("none")
    ));
    if r.by_agent.is_empty() {
        out.push_str(&format!(
            "(no activity recorded in window '{}')\n",
            r.window
        ));
        return out;
    }
    out.push_str(&format!(
        "{:<12} {:>6} {:>5} {:>6} {:>10} {:>6}\n",
        "AGENT", "GUARD", "BLK", "CALLS", "TOKENS", "BG"
    ));
    for row in &r.by_agent {
        out.push_str(&format!(
            "{:<12} {:>6} {:>5} {:>6} {:>10} {:>6}\n",
            row.agent,
            row.guard_events,
            row.guard_blocks,
            row.api_calls,
            traffic::format_tokens(row.total_tokens),
            row.bg_calls
        ));
    }
    out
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

pub fn render_markdown(r: &ExportReport) -> String {
    let mut out = String::new();
    out.push_str("# agent-gate Security Audit Report\n\n");
    out.push_str(&format!(
        "- **Generated (UTC):** `{}`\n- **Window:** `{}`\n- **Posture Grade:** **{}** (`{}/100`: {})\n- **Audit Chain:** `{}` ({}/{} verified, root SHA-256: `{}`)\n- **Guard Events:** {} total ({} blocked, {} ask/warn)\n- **Token Telemetry:** {} API calls, {} tokens ({} background)\n\n",
        r.generated_at,
        r.window,
        r.posture.grade,
        r.posture.score,
        r.posture.label,
        if r.audit_chain.verified { "VERIFIED" } else { "FAILED" },
        r.audit_chain.verified_lines,
        r.audit_chain.total_lines,
        r.audit_chain.root_sha256.as_deref().unwrap_or("none"),
        r.total_guard_events,
        r.total_blocks,
        r.total_asks,
        r.total_api_calls,
        traffic::format_tokens(r.total_tokens),
        r.bg_calls,
    ));

    out.push_str("## Prevented Impact (OWASP Agentic Top 10)\n\n");
    if r.incidents.is_empty() {
        out.push_str("No blocked or escalated incidents recorded in this window.\n\n");
    } else {
        out.push_str("| Severity | OWASP | Rule | Hits | Prevented Blast Radius |\n");
        out.push_str("| --- | --- | --- | ---: | --- |\n");
        for inc in &r.incidents {
            out.push_str(&format!(
                "| {} | `{}` {} | `{}` | {} | {} |\n",
                inc.severity.label(),
                inc.owasp_id,
                inc.owasp_title,
                md_escape(&audit::redact(&inc.rule)),
                inc.count,
                md_escape(&audit::redact(&inc.prevented_blast_radius)),
            ));
        }
        out.push('\n');
    }

    out.push_str("## Agent Activity\n\n");
    if r.by_agent.is_empty() {
        out.push_str("No agent activity recorded in this window.\n\n");
    } else {
        out.push_str("| Agent | Guard | Block | Ask | API Calls | Total Tokens | BG Calls |\n");
        out.push_str("| --- | ---: | ---: | ---: | ---: | ---: | ---: |\n");
        for row in &r.by_agent {
            out.push_str(&format!(
                "| `{}` | {} | {} | {} | {} | {} | {} |\n",
                md_escape(&audit::redact(&row.agent)),
                row.guard_events,
                row.guard_blocks,
                row.guard_asks,
                row.api_calls,
                traffic::format_tokens(row.total_tokens),
                row.bg_calls
            ));
        }
        out.push('\n');
    }

    if !r.posture.recommendations.is_empty() {
        out.push_str("## Remediation Checklist\n\n");
        for rec in &r.posture.recommendations {
            out.push_str(&format!("- [ ] {}\n", audit::redact(rec)));
        }
        out.push('\n');
    }
    out
}

/// Render SARIF 2.1.0 JSON for CI pipelines and GitHub Code Scanning / Security tab.
pub fn render_sarif(r: &ExportReport) -> Result<String> {
    let mut rules_map: BTreeMap<String, serde_json::Value> = BTreeMap::new();
    let mut results: Vec<serde_json::Value> = Vec::new();

    for inc in &r.incidents {
        rules_map.entry(inc.rule.clone()).or_insert_with(|| {
            json!({
                "id": inc.rule,
                "shortDescription": { "text": inc.prevented_blast_radius },
                "help": { "text": inc.remediation },
                "defaultConfiguration": { "level": inc.severity.sarif_level() },
                "properties": {
                    "tags": ["security", "ai-agent", inc.owasp_id, inc.severity.as_str()],
                    "owasp": format!("{} {}", inc.owasp_id, inc.owasp_title),
                }
            })
        });
        results.push(json!({
            "ruleId": inc.rule,
            "level": inc.severity.sarif_level(),
            "message": {
                "text": format!(
                    "[{} {}] {} ({} occurrence(s); sample: {})",
                    inc.owasp_id,
                    inc.action,
                    inc.prevented_blast_radius,
                    inc.count,
                    audit::redact(&inc.sample_command)
                )
            },
            "properties": {
                "count": inc.count,
                "owasp": inc.owasp_id,
                "severity": inc.severity.as_str(),
                "lastSeen": inc.last_seen,
            }
        }));
    }

    for chk in &r.doctor_checks {
        if chk.level == CheckLevel::Pass {
            continue;
        }
        let rule_id = format!("doctor/{}", chk.check);
        let level = if chk.level == CheckLevel::Fail {
            "error"
        } else {
            "warning"
        };
        rules_map.entry(rule_id.clone()).or_insert_with(|| {
            json!({
                "id": rule_id,
                "shortDescription": { "text": format!("Guardrail health check: {}", chk.check) },
                "help": { "text": chk.fix.as_deref().unwrap_or("Run `agent-gate doctor --fix`.") },
                "defaultConfiguration": { "level": level },
                "properties": { "tags": ["security", "posture", "doctor"] }
            })
        });
        results.push(json!({
            "ruleId": rule_id,
            "level": level,
            "message": { "text": audit::redact(&chk.detail) }
        }));
    }

    let sarif = json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "agent-gate",
                    "version": env!("CARGO_PKG_VERSION"),
                    "informationUri": "https://github.com/UnknownDevBUG/agent-gate",
                    "rules": rules_map.into_values().collect::<Vec<_>>(),
                }
            },
            "properties": {
                "window": r.window,
                "generatedAt": r.generated_at,
                "postureGrade": r.posture.grade,
                "postureScore": r.posture.score,
                "auditChainVerified": r.audit_chain.verified,
                "auditChainRootSha256": r.audit_chain.root_sha256,
            },
            "results": results,
        }]
    });
    Ok(serde_json::to_string_pretty(&sarif)?)
}

pub(super) fn export_pdf_via_browser(html: &str, pdf_path: &Path) -> Result<()> {
    let browser = find_headless_browser().ok_or_else(|| {
        anyhow::anyhow!(
            "cannot export PDF: no headless Chromium/Chrome/Edge binary found on this machine \
             (use `--format html -o report.html` and print to PDF from any browser)"
        )
    })?;
    if let Some(parent) = pdf_path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)
            .with_context(|| format!("cannot create directory {}", parent.display()))?;
    }
    let abs_pdf = if pdf_path.is_absolute() {
        pdf_path.to_path_buf()
    } else {
        std::env::current_dir()?.join(pdf_path)
    };
    let stamp = format!("{}-{}", std::process::id(), audit::now_unix());
    let tmp_html = std::env::temp_dir().join(format!("agent-gate-report-{stamp}.html"));
    let tmp_pdf = std::env::temp_dir().join(format!("agent-gate-report-{stamp}.pdf"));
    let tmp_profile = std::env::temp_dir().join(format!("agent-gate-chrome-{stamp}"));
    fs::create_dir_all(&tmp_profile)
        .with_context(|| format!("cannot create temp profile {}", tmp_profile.display()))?;
    fs::write(&tmp_html, html.as_bytes())
        .with_context(|| format!("cannot write temp HTML {}", tmp_html.display()))?;
    let file_url = format!("file://{}", tmp_html.display());
    let output = Command::new(&browser)
        .args([
            "--headless=new",
            "--disable-gpu",
            "--no-first-run",
            "--no-default-browser-check",
            "--disable-extensions",
            "--disable-crash-reporter",
            "--no-pdf-header-footer",
            &format!("--user-data-dir={}", tmp_profile.display()),
            &format!("--print-to-pdf={}", tmp_pdf.display()),
            &file_url,
        ])
        .output();
    let _ = fs::remove_file(&tmp_html);
    let _ = fs::remove_dir_all(&tmp_profile);
    let output = output.with_context(|| format!("failed to launch {}", browser.display()))?;

    let pdf_bytes = fs::read(&tmp_pdf).ok();
    let _ = fs::remove_file(&tmp_pdf);
    let valid_pdf = pdf_bytes.as_ref().is_some_and(|b| {
        b.len() > 100
            && b.starts_with(b"%PDF-")
            && b[b.len().saturating_sub(64)..]
                .windows(5)
                .any(|w| w == b"%%EOF")
    });
    if !valid_pdf {
        bail!(
            "headless browser PDF export failed ({}) - {}",
            browser.display(),
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    fs::write(&abs_pdf, pdf_bytes.unwrap())
        .with_context(|| format!("cannot write PDF report to {}", abs_pdf.display()))?;
    Ok(())
}

fn find_headless_browser() -> Option<PathBuf> {
    let candidates = [
        "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
        "/Applications/Chromium.app/Contents/MacOS/Chromium",
        "/Applications/Brave Browser.app/Contents/MacOS/Brave Browser",
        "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
        "/usr/bin/chromium",
        "/usr/bin/chromium-browser",
        "/usr/bin/google-chrome",
        "/usr/bin/microsoft-edge",
    ];
    for path in candidates {
        let p = PathBuf::from(path);
        if p.is_file() {
            return Some(p);
        }
    }
    for name in [
        "google-chrome",
        "chromium",
        "chromium-browser",
        "msedge",
        "chrome",
    ] {
        if let Ok(path_env) = std::env::var("PATH") {
            for dir in std::env::split_paths(&path_env) {
                let candidate = dir.join(name);
                if candidate.is_file() {
                    return Some(candidate);
                }
            }
        }
    }
    None
}

fn csv_escape(s: &str) -> String {
    if s.contains(',') || s.contains('"') || s.contains('\n') {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_string()
    }
}

fn md_escape(s: &str) -> String {
    s.replace('|', "\\|").replace('\n', " ")
}
