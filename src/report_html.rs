//! Formal print-ready A4 HTML security report renderer (`agent-gate report --format html`).
//!
//! Typographic print layout (Booktabs tables, frameless inline SVG bars, zero card clutter).
//! Security guarantees:
//! - Strict `html_escape` on every dynamic field (immune to XSS from untrusted commands/paths).
//! - Strict `Content-Security-Policy` with `script-src 'none'` and zero external network/CDN loads.
//! - Every command and detail string passes through `audit::redact` before rendering.

use std::fmt::Write as _;

use crate::audit;
use crate::doctor::CheckLevel;
use crate::impact::ImpactSeverity;
use crate::report::ExportReport;
use crate::traffic;

/// Escape HTML special characters so untrusted audit strings can never break out of text/attribute nodes.
pub fn html_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 16);
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

fn safe(input: &str) -> String {
    html_escape(&audit::redact(input))
}

/// Render a standalone, print-ready A4 HTML audit report with frameless inline SVG bars.
pub fn render_html(r: &ExportReport) -> String {
    let mut html = String::with_capacity(14_336);
    let version = env!("CARGO_PKG_VERSION");
    let chain_status = if r.audit_chain.verified {
        "VERIFIED"
    } else {
        "FAILED"
    };
    let chain_cls = if r.audit_chain.verified {
        "st-pass"
    } else {
        "st-crit"
    };
    let grade_cls = match r.posture.grade {
        "A" | "B" => "st-pass",
        "C" => "st-high",
        _ => "st-crit",
    };

    let _ = write!(
        html,
        r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src data:; script-src 'none'; base-uri 'none'; form-action 'none';">
<title>agent-gate Security Audit Report ({window})</title>
<style>
  @page {{ size: A4; margin: 15mm 16mm; }}
  * {{ box-sizing: border-box; }}
  html, body {{
    margin: 0; padding: 0; background: #ffffff; color: #111827;
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Helvetica, Arial, sans-serif;
    font-size: 12.5px; line-height: 1.5;
    -webkit-print-color-adjust: exact; print-color-adjust: exact;
  }}
  main {{
    max-width: 860px; margin: 0 auto; padding: 34px 36px 40px;
  }}
  @media print {{
    html, body {{ font-size: 10.5px; }}
    main {{ max-width: none; padding: 0; }}
    section {{ break-inside: avoid; }}
    tr {{ break-inside: avoid; }}
  }}
  header.doc-head {{
    display: flex; justify-content: space-between; align-items: flex-end; gap: 24px; flex-wrap: wrap;
    border-bottom: 2px solid #111827; padding-bottom: 14px; margin-bottom: 22px;
  }}
  h1 {{
    font-family: Georgia, "Iowan Old Style", "Times New Roman", serif;
    font-size: 24px; font-weight: 700; letter-spacing: -0.01em; margin: 0 0 3px; color: #111827;
  }}
  .subtitle {{ margin: 0; font-size: 12px; color: #4b5563; }}
  dl.meta {{
    display: grid; grid-template-columns: auto auto; gap: 2px 14px; margin: 0;
    font-size: 11px; color: #4b5563;
  }}
  dl.meta dt {{ text-align: right; }}
  dl.meta dd {{ margin: 0; color: #111827; font-weight: 600; }}
  .mono {{
    font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
    font-variant-numeric: tabular-nums;
  }}
  h2 {{
    font-family: Georgia, "Iowan Old Style", "Times New Roman", serif;
    font-size: 15px; font-weight: 700; color: #111827;
    margin: 26px 0 10px; padding-bottom: 4px; border-bottom: 1px solid #d1d5db;
  }}
  table.ledger {{
    width: 100%; border-collapse: collapse; margin: 8px 0 12px;
    border-top: 1.5px solid #111827; border-bottom: 1px solid #d1d5db;
  }}
  table.ledger td {{
    padding: 9px 10px 9px 0; border: 0; vertical-align: baseline;
  }}
  .metric-k {{
    display: block; font-size: 10px; text-transform: uppercase; letter-spacing: 0.06em; color: #6b7280;
  }}
  .metric-v {{
    display: block; font-size: 18px; font-weight: 700; color: #111827;
    font-variant-numeric: tabular-nums; margin-top: 1px;
  }}
  .prose {{ margin: 0 0 10px; color: #374151; max-width: 74ch; }}
  .sev-line {{
    margin: 0 0 12px; font-size: 11.5px; color: #374151;
    font-variant-numeric: tabular-nums;
  }}
  .st-crit {{ color: #991b1b; font-weight: 700; }}
  .st-high {{ color: #9a3412; font-weight: 700; }}
  .st-med {{ color: #1f2937; font-weight: 600; }}
  .st-low {{ color: #6b7280; font-weight: 600; }}
  .st-pass {{ color: #166534; font-weight: 700; }}
  table.data {{
    width: 100%; border-collapse: collapse; margin: 8px 0 6px; font-size: 11.5px;
    border-top: 1.5px solid #111827; border-bottom: 1.5px solid #111827;
  }}
  table.data th {{
    text-align: left; font-size: 10px; font-weight: 700; text-transform: uppercase;
    letter-spacing: 0.05em; color: #374151;
    padding: 7px 8px 7px 0; border-bottom: 1px solid #111827; background: transparent;
  }}
  table.data td {{
    padding: 7px 8px 7px 0; border-bottom: 1px solid #e5e7eb; vertical-align: top;
  }}
  table.data tbody tr:last-child td {{ border-bottom: 0; }}
  table.data th.num, table.data td.num {{ text-align: right; padding-right: 0; font-variant-numeric: tabular-nums; }}
  .sub {{ display: block; font-size: 10.5px; color: #6b7280; margin-top: 2px; overflow-wrap: break-word; }}
  .sub.mono {{ word-break: break-all; }}
  .svg-block {{ margin: 4px 0 14px; }}
  ol.remediation {{ margin: 6px 0; padding-left: 18px; color: #1f2937; }}
  ol.remediation li {{ margin-bottom: 5px; }}
  footer.attest {{
    margin-top: 28px; padding-top: 10px; border-top: 1.5px solid #111827;
    font-size: 10.5px; color: #4b5563;
    display: flex; justify-content: space-between; gap: 16px; flex-wrap: wrap;
  }}
</style>
</head>
<body>
<main>
  <header class="doc-head">
    <div>
      <h1>agent-gate Security Audit Report</h1>
      <p class="subtitle">Runtime policy enforcement, prevented blast radius, and audit chain integrity</p>
    </div>
    <dl class="meta">
      <dt>Window</dt><dd class="mono">{window}</dd>
      <dt>Generated (UTC)</dt><dd class="mono">{generated}</dd>
      <dt>Engine</dt><dd class="mono">agent-gate v{version}</dd>
      <dt>Audit Chain</dt><dd class="mono {chain_cls}">{chain_status} ({verified_lines}/{total_lines})</dd>
    </dl>
  </header>

  <section aria-label="Executive Summary">
    <h2>1. Executive Summary</h2>
    <table class="ledger" role="presentation">
      <tr>
        <td><span class="metric-k">Posture</span><span class="metric-v {grade_cls}">{grade} ({score}/100)</span></td>
        <td><span class="metric-k">Guard Events</span><span class="metric-v">{events}</span></td>
        <td><span class="metric-k">Blocked</span><span class="metric-v">{blocks}</span></td>
        <td><span class="metric-k">Ask / Warn</span><span class="metric-v">{asks}</span></td>
        <td><span class="metric-k">API Tokens</span><span class="metric-v">{tokens}</span></td>
      </tr>
    </table>
    <p class="prose">{summary}</p>
  </section>
"#,
        window = safe(&r.window),
        generated = safe(&r.generated_at),
        version = html_escape(version),
        chain_cls = chain_cls,
        chain_status = chain_status,
        verified_lines = r.audit_chain.verified_lines,
        total_lines = r.audit_chain.total_lines,
        grade_cls = grade_cls,
        grade = html_escape(r.posture.grade),
        score = r.posture.score,
        events = r.total_guard_events,
        blocks = r.total_blocks,
        asks = r.total_asks,
        tokens = html_escape(&traffic::format_tokens(r.total_tokens)),
        summary = safe(&r.posture.summary),
    );

    render_impact_section(&mut html, r);
    render_agents_section(&mut html, r);
    render_bom_and_checks_section(&mut html, r);
    render_remediation_section(&mut html, r);

    let root_sha = r.audit_chain.root_sha256.as_deref().unwrap_or("none");
    let _ = write!(
        html,
        r#"  <footer class="attest">
    <div><strong>Audit Chain Root SHA-256:</strong> <span class="mono">{root_sha}</span></div>
    <div>Verify locally: <span class="mono">agent-gate audit-verify</span></div>
  </footer>
</main>
</body>
</html>
"#,
        root_sha = safe(root_sha),
    );
    html
}

fn render_impact_section(html: &mut String, r: &ExportReport) {
    html.push_str(
        r#"  <section aria-label="Prevented Incidents and OWASP Impact">
    <h2>2. Prevented Incidents &amp; OWASP Agentic Top 10 Impact</h2>
"#,
    );

    if r.incidents.is_empty() {
        html.push_str(
            r#"    <p class="prose">No blocked or escalated incidents recorded in the selected window.</p>
  </section>
"#,
        );
        return;
    }

    let (mut crit, mut high, mut med, mut low) = (0usize, 0usize, 0usize, 0usize);
    for inc in &r.incidents {
        match inc.severity {
            ImpactSeverity::Critical => crit += inc.count,
            ImpactSeverity::High => high += inc.count,
            ImpactSeverity::Medium => med += inc.count,
            ImpactSeverity::Low => low += inc.count,
        }
    }
    let _ = writeln!(
        html,
        r#"    <p class="sev-line"><strong>Severity totals:</strong> <span class="st-crit">{crit} Critical</span> &middot; <span class="st-high">{high} High</span> &middot; <span class="st-med">{med} Medium</span> &middot; <span class="st-low">{low} Low</span></p>"#
    );

    html.push_str(&render_owasp_bar_svg(r));

    html.push_str(
        r#"    <table class="data">
      <thead>
        <tr>
          <th style="width:76px;">Severity</th>
          <th style="width:148px;">OWASP</th>
          <th style="width:190px;">Rule &amp; Target</th>
          <th>Prevented Blast Radius</th>
          <th class="num" style="width:42px;">Hits</th>
        </tr>
      </thead>
      <tbody>
"#,
    );
    for inc in &r.incidents {
        let sev_cls = severity_text_class(inc.severity);
        let _ = write!(
            html,
            r#"        <tr>
          <td class="mono {sev_cls}">{sev}</td>
          <td><strong class="mono">{owasp}</strong><span class="sub">{owasp_title}</span></td>
          <td><strong class="mono">{rule}</strong><span class="sub mono">{cmd}</span></td>
          <td>{impact}</td>
          <td class="num mono">{count}</td>
        </tr>
"#,
            sev_cls = sev_cls,
            sev = inc.severity.label(),
            owasp = html_escape(&inc.owasp_id),
            owasp_title = html_escape(&inc.owasp_title),
            rule = safe(&inc.rule),
            cmd = safe(&inc.sample_command),
            impact = safe(&inc.prevented_blast_radius),
            count = inc.count,
        );
    }
    html.push_str("      </tbody>\n    </table>\n  </section>\n");
}

fn render_owasp_bar_svg(r: &ExportReport) -> String {
    if r.owasp_summary.is_empty() {
        return String::new();
    }
    let max_count = r
        .owasp_summary
        .iter()
        .map(|b| b.count)
        .max()
        .unwrap_or(1)
        .max(1) as f64;
    let row_h = 22;
    let height = r.owasp_summary.len() * row_h + 6;
    let mut svg = format!(
        r#"    <div class="svg-block">
      <svg viewBox="0 0 788 {height}" width="100%" preserveAspectRatio="xMinYMid meet" role="img" aria-label="OWASP Agentic category distribution">
"#
    );
    for (i, bucket) in r.owasp_summary.iter().enumerate() {
        let y = (i * row_h + 3) as f64;
        let bar_w = ((bucket.count as f64 / max_count) * 440.0).max(4.0);
        let label = format!("{}  {}", bucket.id, bucket.title);
        let _ = writeln!(
            svg,
            r##"        <text x="0" y="{ty:.1}" font-size="11" fill="#1f2937" font-family="sans-serif">{label}</text>
        <rect x="290" y="{ry:.1}" width="{bar_w:.1}" height="10" fill="#111827" />
        <text x="{vx:.1}" y="{ty:.1}" font-size="11" font-weight="700" fill="#111827" font-family="monospace">{count}</text>"##,
            ty = y + 9.5,
            ry = y + 1.0,
            vx = 298.0 + bar_w,
            label = html_escape(&label),
            count = bucket.count,
        );
    }
    svg.push_str("      </svg>\n    </div>\n");
    svg
}

fn render_agents_section(html: &mut String, r: &ExportReport) {
    html.push_str(
        r#"  <section aria-label="Agent Activity and Token Telemetry">
    <h2>3. Agent Activity &amp; Token Telemetry</h2>
"#,
    );
    if r.by_agent.is_empty() {
        html.push_str(
            r#"    <p class="prose">No agent guard or proxy traffic recorded in this window.</p>
  </section>
"#,
        );
        return;
    }
    html.push_str(
        r#"    <table class="data">
      <thead>
        <tr>
          <th>Agent</th>
          <th class="num">Guard</th>
          <th class="num">Block</th>
          <th class="num">Ask</th>
          <th class="num">API Calls</th>
          <th class="num">Total Tokens</th>
          <th class="num">BG Calls</th>
        </tr>
      </thead>
      <tbody>
"#,
    );
    for row in &r.by_agent {
        let _ = write!(
            html,
            r#"        <tr>
          <td class="mono"><strong>{agent}</strong></td>
          <td class="num mono">{guard}</td>
          <td class="num mono">{blk}</td>
          <td class="num mono">{ask}</td>
          <td class="num mono">{calls}</td>
          <td class="num mono">{tok}</td>
          <td class="num mono">{bg}</td>
        </tr>
"#,
            agent = safe(&row.agent),
            guard = row.guard_events,
            blk = row.guard_blocks,
            ask = row.guard_asks,
            calls = row.api_calls,
            tok = html_escape(&traffic::format_tokens(row.total_tokens)),
            bg = row.bg_calls,
        );
    }
    html.push_str("      </tbody>\n    </table>\n  </section>\n");
}

fn render_bom_and_checks_section(html: &mut String, r: &ExportReport) {
    html.push_str(
        r#"  <section aria-label="Control Health and Agent Bill of Materials">
    <h2>4. Control Health &amp; Agent Bill of Materials (AIBOM)</h2>
"#,
    );
    if let Some(bom) = &r.bom {
        let _ = write!(
            html,
            r#"    <p class="prose">
      Policy <span class="mono">{pol}</span> &middot; Mode <strong class="mono">{mode}</strong>
      &middot; OS Lock <strong>{locked}</strong> &middot; AST <strong>{ast}</strong>
      &middot; Workspace Jail <strong>{jail}</strong> &middot; Rules <strong class="mono">{rules}</strong>
      &middot; MCP Configs <strong class="mono">{mcp}</strong>
    </p>
"#,
            pol = safe(&bom.policy_path.display().to_string()),
            mode = safe(&bom.mode),
            locked = if bom.os_locked { "ON" } else { "OFF" },
            ast = if bom.ast_enabled { "ON" } else { "OFF" },
            jail = if bom.workspace_only { "ON" } else { "OFF" },
            rules = bom.rules_count,
            mcp = bom.mcp_configs.len(),
        );
    }
    if !r.doctor_checks.is_empty() {
        html.push_str(
            r#"    <table class="data">
      <thead><tr><th style="width:64px;">Status</th><th style="width:128px;">Control</th><th>Detail</th></tr></thead>
      <tbody>
"#,
        );
        for c in &r.doctor_checks {
            let (cls, txt) = match c.level {
                CheckLevel::Pass => ("st-pass", "PASS"),
                CheckLevel::Warn => ("st-high", "WARN"),
                CheckLevel::Fail => ("st-crit", "FAIL"),
            };
            let _ = write!(
                html,
                r#"        <tr>
          <td class="mono {cls}">{txt}</td>
          <td class="mono">{check}</td>
          <td>{detail}</td>
        </tr>
"#,
                cls = cls,
                txt = txt,
                check = safe(&c.check),
                detail = safe(&c.detail),
            );
        }
        html.push_str("      </tbody>\n    </table>\n");
    }
    html.push_str("  </section>\n");
}

fn render_remediation_section(html: &mut String, r: &ExportReport) {
    html.push_str(
        r#"  <section aria-label="Remediation Checklist">
    <h2>5. Remediation</h2>
"#,
    );
    if r.posture.recommendations.is_empty() {
        html.push_str(
            r#"    <p class="prose">No open control gaps detected. Re-run <span class="mono">agent-gate doctor --bom</span> after adding new agents or MCP servers.</p>
  </section>
"#,
        );
        return;
    }
    html.push_str("    <ol class=\"remediation\">\n");
    for rec in &r.posture.recommendations {
        let _ = writeln!(html, "      <li>{}</li>", safe(rec));
    }
    html.push_str("    </ol>\n  </section>\n");
}

fn severity_text_class(sev: ImpactSeverity) -> &'static str {
    match sev {
        ImpactSeverity::Critical => "st-crit",
        ImpactSeverity::High => "st-high",
        ImpactSeverity::Medium => "st-med",
        ImpactSeverity::Low => "st-low",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::impact::PostureAssessment;
    use crate::report::{AgentReportRow, AuditChainSummary, IncidentRow, OwaspBucket};

    #[test]
    fn html_report_escapes_xss_redacts_secrets_and_enforces_csp() {
        let secret = ["sk-ant-", "secretvalue1234567890"].concat();
        let rep = ExportReport {
            generated_at: "2026-12-31 00:00:00Z".to_string(),
            window: "24h".to_string(),
            total_guard_events: 1,
            total_blocks: 1,
            total_asks: 0,
            total_api_calls: 0,
            total_tokens: 0,
            bg_calls: 0,
            bg_tokens: 0,
            by_agent: vec![AgentReportRow {
                agent: "<script>alert(1)</script>".to_string(),
                guard_events: 1,
                guard_blocks: 1,
                guard_asks: 0,
                api_calls: 0,
                input_tokens: 0,
                output_tokens: 0,
                cache_tokens: 0,
                total_tokens: 0,
                bg_calls: 0,
                bg_tokens: 0,
            }],
            posture: PostureAssessment {
                grade: "A",
                score: 96,
                label: "Strong",
                summary: "OK".to_string(),
                recommendations: vec![],
            },
            audit_chain: AuditChainSummary {
                verified: true,
                total_lines: 1,
                verified_lines: 1,
                legacy_lines: 0,
                root_sha256: Some("abc123".to_string()),
                errors: vec![],
            },
            incidents: vec![IncidentRow {
                rule: "block-read-env".to_string(),
                action: "block".to_string(),
                count: 1,
                severity: ImpactSeverity::Critical,
                owasp_id: "ASI03".to_string(),
                owasp_title: "Identity and Privilege Abuse".to_string(),
                prevented_blast_radius: "Prevented secret leak".to_string(),
                remediation: "Keep locked".to_string(),
                sample_command: format!("<img src=x onerror=alert(1)> {secret}"),
                last_seen: "2026-12-31 00:00:00Z".to_string(),
            }],
            owasp_summary: vec![OwaspBucket {
                id: "ASI03".to_string(),
                title: "Identity and Privilege Abuse".to_string(),
                count: 1,
            }],
            doctor_checks: vec![],
            bom: None,
        };

        let html = render_html(&rep);
        assert!(html.contains("script-src 'none'"));
        assert!(!html.contains("<script>alert(1)</script>"));
        assert!(!html.contains("<img src=x onerror=alert(1)>"));
        assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
        assert!(html.contains("&lt;img src=x onerror=alert(1)&gt;"));
        assert!(!html.contains(&secret));
        assert!(html.contains("[REDACTED]"));
    }
}
