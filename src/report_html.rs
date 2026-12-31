//! Formal print-ready A4 HTML security report renderer (`agent-gate report --format html`).
//!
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

/// Render a standalone, print-ready A4 HTML audit report with inline SVG charts.
pub fn render_html(r: &ExportReport) -> String {
    let mut html = String::with_capacity(16_384);
    let version = env!("CARGO_PKG_VERSION");
    let chain_badge = if r.audit_chain.verified {
        "VERIFIED"
    } else {
        "FAILED"
    };
    let chain_class = if r.audit_chain.verified {
        "badge-ok"
    } else {
        "badge-crit"
    };
    let grade_class = match r.posture.grade {
        "A" | "B" => "grade-strong",
        "C" => "grade-mod",
        _ => "grade-weak",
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
  @page {{ size: A4; margin: 14mm 15mm; }}
  * {{ box-sizing: border-box; }}
  :root {{
    --ink: #111827;
    --ink-muted: #475569;
    --paper: #ffffff;
    --surface: #f8fafc;
    --line: #dbe2ea;
    --accent: #0f5132;
    --accent-soft: #ecfdf5;
    --crit: #991b1b;
    --crit-soft: #fef2f2;
    --high: #b45309;
    --high-soft: #fffbeb;
    --med: #0369a1;
    --med-soft: #f0f9ff;
    --low: #475569;
    --low-soft: #f1f5f9;
  }}
  html, body {{
    margin: 0; padding: 0; background: #eef2f6; color: var(--ink);
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Helvetica, Arial, sans-serif;
    font-size: 13px; line-height: 1.5;
    -webkit-print-color-adjust: exact; print-color-adjust: exact;
  }}
  .page {{
    max-width: 960px; margin: 20px auto; background: var(--paper);
    border: 1px solid var(--line); padding: 32px 36px;
  }}
  @media print {{
    html, body {{ background: var(--paper); font-size: 11px; }}
    .page {{ max-width: none; margin: 0; border: 0; padding: 0; }}
    section {{ break-inside: avoid; }}
    tr {{ break-inside: avoid; }}
  }}
  header.masthead {{
    border-top: 4px solid var(--accent);
    border-bottom: 1px solid var(--line);
    padding: 16px 0 18px; margin-bottom: 22px;
    display: flex; justify-content: space-between; align-items: flex-end; gap: 20px; flex-wrap: wrap;
  }}
  .eyebrow {{
    font-size: 11px; font-weight: 700; letter-spacing: 0.08em; text-transform: uppercase;
    color: var(--accent); margin-bottom: 4px;
  }}
  h1 {{
    font-family: Georgia, "Iowan Old Style", "Times New Roman", serif;
    font-size: 26px; font-weight: 700; line-height: 1.15; margin: 0; color: var(--ink);
  }}
  .meta-grid {{
    display: grid; grid-template-columns: repeat(2, auto); gap: 4px 18px;
    font-size: 11.5px; color: var(--ink-muted); text-align: right;
  }}
  .meta-grid strong {{ color: var(--ink); font-weight: 600; }}
  .mono {{ font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-variant-numeric: tabular-nums; }}
  h2 {{
    font-family: Georgia, "Iowan Old Style", "Times New Roman", serif;
    font-size: 16px; font-weight: 700; color: var(--ink);
    border-bottom: 1px solid var(--line); padding-bottom: 5px; margin: 24px 0 12px;
  }}
  .exec-split {{
    display: grid; grid-template-columns: 200px 1fr; gap: 20px; align-items: stretch;
  }}
  @media (max-width: 680px) {{ .exec-split {{ grid-template-columns: 1fr; }} }}
  .grade-panel {{
    border: 1px solid var(--line); background: var(--surface); padding: 16px;
    display: flex; flex-direction: column; justify-content: space-between;
  }}
  .grade-letter {{
    font-family: Georgia, "Times New Roman", serif; font-size: 48px; font-weight: 700; line-height: 1;
  }}
  .grade-strong {{ color: var(--accent); }}
  .grade-mod {{ color: var(--high); }}
  .grade-weak {{ color: var(--crit); }}
  .kpi-strip {{
    display: grid; grid-template-columns: repeat(4, 1fr); gap: 10px; margin-bottom: 12px;
  }}
  @media (max-width: 680px) {{ .kpi-strip {{ grid-template-columns: repeat(2, 1fr); }} }}
  .kpi {{
    border: 1px solid var(--line); padding: 10px 12px; background: var(--paper);
  }}
  .kpi-label {{ font-size: 10.5px; text-transform: uppercase; letter-spacing: 0.05em; color: var(--ink-muted); }}
  .kpi-val {{ font-size: 20px; font-weight: 700; color: var(--ink); margin-top: 2px; font-variant-numeric: tabular-nums; }}
  .summary-copy {{ margin: 0; color: var(--ink-muted); max-width: 68ch; }}
  .badge {{
    display: inline-block; padding: 1px 7px; font-size: 10.5px; font-weight: 700;
    letter-spacing: 0.04em; border-radius: 3px; border: 1px solid transparent;
  }}
  .badge-ok {{ background: var(--accent-soft); color: var(--accent); border-color: #a7f3d0; }}
  .badge-crit {{ background: var(--crit-soft); color: var(--crit); border-color: #fecaca; }}
  .badge-high {{ background: var(--high-soft); color: var(--high); border-color: #fde68a; }}
  .badge-med {{ background: var(--med-soft); color: var(--med); border-color: #bae6fd; }}
  .badge-low {{ background: var(--low-soft); color: var(--low); border-color: var(--line); }}
  table {{ width: 100%; border-collapse: collapse; margin: 8px 0 4px; font-size: 12px; }}
  th {{
    text-align: left; font-size: 10.5px; text-transform: uppercase; letter-spacing: 0.05em;
    color: var(--ink-muted); background: var(--surface);
    border-top: 1px solid var(--line); border-bottom: 1px solid var(--line); padding: 7px 8px;
  }}
  td {{ border-bottom: 1px solid var(--line); padding: 7px 8px; vertical-align: top; }}
  td.num, th.num {{ text-align: right; font-variant-numeric: tabular-nums; }}
  .cmd {{ font-size: 11px; color: var(--ink-muted); word-break: break-all; display: block; margin-top: 2px; }}
  .chart-wrap {{
    border: 1px solid var(--line); background: var(--paper); padding: 14px 16px; margin: 10px 0 14px;
  }}
  .chart-title {{ font-size: 11.5px; font-weight: 700; color: var(--ink); margin-bottom: 8px; }}
  .remediation {{ padding-left: 18px; margin: 6px 0; }}
  .remediation li {{ margin-bottom: 6px; }}
  footer.attest {{
    margin-top: 28px; padding-top: 12px; border-top: 2px solid var(--ink);
    font-size: 11px; color: var(--ink-muted); display: flex; justify-content: space-between; gap: 16px; flex-wrap: wrap;
  }}
</style>
</head>
<body>
<main class="page">
  <header class="masthead">
    <div>
      <div class="eyebrow">AI Agent Runtime Security Assessment</div>
      <h1>agent-gate Security Audit Report</h1>
    </div>
    <div class="meta-grid">
      <span>Window</span><strong class="mono">{window}</strong>
      <span>Generated (UTC)</span><strong class="mono">{generated}</strong>
      <span>Engine</span><strong class="mono">agent-gate v{version}</strong>
      <span>Audit Chain</span><span><span class="badge {chain_class}">{chain_badge}</span></span>
    </div>
  </header>

  <section aria-label="Executive Summary">
    <h2>1. Executive Posture Summary</h2>
    <div class="exec-split">
      <div class="grade-panel">
        <div>
          <div class="kpi-label">Posture Grade</div>
          <div class="grade-letter {grade_class}">{grade}</div>
          <div style="font-weight:600;margin-top:2px;">{score}/100 &middot; {label}</div>
        </div>
        <div style="margin-top:12px;font-size:11px;color:var(--ink-muted);">
          Chain entries: <strong class="mono">{verified_lines}/{total_lines}</strong>
        </div>
      </div>
      <div>
        <div class="kpi-strip">
          <div class="kpi"><div class="kpi-label">Guard Events</div><div class="kpi-val">{events}</div></div>
          <div class="kpi"><div class="kpi-label">Blocked</div><div class="kpi-val">{blocks}</div></div>
          <div class="kpi"><div class="kpi-label">Ask / Escalated</div><div class="kpi-val">{asks}</div></div>
          <div class="kpi"><div class="kpi-label">API Tokens</div><div class="kpi-val">{tokens}</div></div>
        </div>
        <p class="summary-copy">{summary}</p>
      </div>
    </div>
  </section>
"#,
        window = safe(&r.window),
        generated = safe(&r.generated_at),
        version = html_escape(version),
        chain_class = chain_class,
        chain_badge = chain_badge,
        grade_class = grade_class,
        grade = html_escape(r.posture.grade),
        score = r.posture.score,
        label = html_escape(r.posture.label),
        verified_lines = r.audit_chain.verified_lines,
        total_lines = r.audit_chain.total_lines,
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
    <div>
      <strong>Audit Chain Root SHA-256:</strong>
      <span class="mono">{root_sha}</span>
    </div>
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
        r#"  <section aria-label="Prevented Blast-Radius Impact">
    <h2>2. Prevented Blast-Radius &amp; OWASP Agentic Top 10 Impact</h2>
"#,
    );

    if r.incidents.is_empty() {
        html.push_str(
            r#"    <p class="summary-copy">No blocked or escalated security incidents recorded in the selected window.</p>
  </section>
"#,
        );
        return;
    }

    html.push_str(&render_severity_svg(r));
    html.push_str(&render_owasp_bar_svg(r));

    html.push_str(
        r#"    <table>
      <thead>
        <tr>
          <th>Severity</th>
          <th>OWASP</th>
          <th>Rule &amp; Redacted Target</th>
          <th>Prevented Blast Radius</th>
          <th class="num">Hits</th>
        </tr>
      </thead>
      <tbody>
"#,
    );
    for inc in &r.incidents {
        let sev_cls = severity_badge_class(inc.severity);
        let _ = write!(
            html,
            r#"        <tr>
          <td><span class="badge {sev_cls}">{sev}</span></td>
          <td class="mono"><strong>{owasp}</strong><div style="font-size:10.5px;color:var(--ink-muted);">{owasp_title}</div></td>
          <td><strong class="mono">{rule}</strong><span class="cmd mono">{cmd}</span></td>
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

fn render_severity_svg(r: &ExportReport) -> String {
    let mut crit = 0usize;
    let mut high = 0usize;
    let mut med = 0usize;
    let mut low = 0usize;
    for inc in &r.incidents {
        match inc.severity {
            ImpactSeverity::Critical => crit += inc.count,
            ImpactSeverity::High => high += inc.count,
            ImpactSeverity::Medium => med += inc.count,
            ImpactSeverity::Low => low += inc.count,
        }
    }
    let total = (crit + high + med + low).max(1) as f64;
    let width = 820.0;
    let segs = [
        ("Critical", crit, "#991b1b"),
        ("High", high, "#b45309"),
        ("Medium", med, "#0369a1"),
        ("Low", low, "#64748b"),
    ];
    let mut svg = String::from(
        r#"    <div class="chart-wrap">
      <div class="chart-title">Intercepted Incident Distribution by Severity</div>
      <svg viewBox="0 0 820 46" width="100%" preserveAspectRatio="xMinYMid meet" role="img" aria-label="Severity distribution bar">
"#,
    );
    let mut x = 0.0;
    for (_, count, color) in segs {
        if count == 0 {
            continue;
        }
        let w = (count as f64 / total) * width;
        let _ = writeln!(
            svg,
            r#"        <rect x="{x:.1}" y="4" width="{w:.1}" height="14" fill="{color}" />"#
        );
        x += w;
    }
    let mut lx = 0.0;
    for (name, count, color) in segs {
        let _ = writeln!(
            svg,
            r##"        <rect x="{lx:.1}" y="28" width="9" height="9" fill="{color}" /><text x="{tx:.1}" y="36" font-size="11.5" fill="#334155" font-family="sans-serif">{name}: {count}</text>"##,
            tx = lx + 14.0
        );
        lx += 165.0;
    }
    svg.push_str("      </svg>\n    </div>\n");
    svg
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
    let row_h = 26;
    let height = r.owasp_summary.len() * row_h + 10;
    let mut svg = format!(
        r#"    <div class="chart-wrap">
      <div class="chart-title">OWASP Agentic Top 10 (ASI01-ASI10) Coverage Breakdown</div>
      <svg viewBox="0 0 820 {height}" width="100%" preserveAspectRatio="xMinYMid meet" role="img" aria-label="OWASP Agentic category counts">
"#
    );
    for (i, bucket) in r.owasp_summary.iter().enumerate() {
        let y = (i * row_h + 5) as f64;
        let bar_w = ((bucket.count as f64 / max_count) * 470.0).max(6.0);
        let label = format!("{} {}", bucket.id, bucket.title);
        let _ = writeln!(
            svg,
            r##"        <text x="0" y="{ty:.1}" font-size="11.5" fill="#111827" font-family="sans-serif">{label}</text>
        <rect x="295" y="{ry:.1}" width="{bar_w:.1}" height="15" rx="2" fill="#0f5132" />
        <text x="{vx:.1}" y="{ty:.1}" font-size="11.5" font-weight="700" fill="#111827" font-family="monospace">{count}</text>"##,
            ty = y + 11.5,
            ry = y,
            vx = 304.0 + bar_w,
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
            r#"    <p class="summary-copy">No agent guard or proxy traffic recorded in this window.</p>
  </section>
"#,
        );
        return;
    }
    html.push_str(
        r#"    <table>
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
        r#"  <section aria-label="Guardrail Health and Agent Bill of Materials">
    <h2>4. Guardrail Control Health &amp; Agent Bill of Materials (AIBOM)</h2>
"#,
    );
    if let Some(bom) = &r.bom {
        let _ = write!(
            html,
            r#"    <p class="summary-copy" style="margin-bottom:10px;">
      Policy: <span class="mono">{pol}</span> &middot; Mode: <strong class="mono">{mode}</strong>
      &middot; OS Lock: <strong>{locked}</strong> &middot; AST: <strong>{ast}</strong>
      &middot; Workspace Jail: <strong>{jail}</strong> &middot; Rules: <strong class="mono">{rules}</strong>
      &middot; MCP Configs: <strong class="mono">{mcp}</strong>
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
            r#"    <table>
      <thead><tr><th>Status</th><th>Control</th><th>Detail</th></tr></thead>
      <tbody>
"#,
        );
        for c in &r.doctor_checks {
            let (cls, txt) = match c.level {
                CheckLevel::Pass => ("badge-ok", "PASS"),
                CheckLevel::Warn => ("badge-high", "WARN"),
                CheckLevel::Fail => ("badge-crit", "FAIL"),
            };
            let _ = write!(
                html,
                r#"        <tr>
          <td><span class="badge {cls}">{txt}</span></td>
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
    <h2>5. Remediation Checklist</h2>
"#,
    );
    if r.posture.recommendations.is_empty() {
        html.push_str(
            r#"    <p class="summary-copy">No open control gaps detected. Continue reviewing audit logs and running <span class="mono">agent-gate doctor --bom</span> after adding new agents or MCP servers.</p>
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

fn severity_badge_class(sev: ImpactSeverity) -> &'static str {
    match sev {
        ImpactSeverity::Critical => "badge-crit",
        ImpactSeverity::High => "badge-high",
        ImpactSeverity::Medium => "badge-med",
        ImpactSeverity::Low => "badge-low",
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
