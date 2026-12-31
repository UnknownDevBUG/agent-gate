//! Interactive `[4] Report` tab for `agent-gate tui`.
//!
//! Displays live Security Posture Grade (`A`-`F`), OWASP Agentic Top 10 (`ASI01`-`ASI10`)
//! prevented impact summary, and lets operators export HTML, PDF, Markdown, SARIF, CSV, JSON,
//! or plain text reports without leaving the terminal monitor (works even when policy is LOCKED).

use std::path::{Path, PathBuf};

use crossterm::event::KeyCode;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Cell, Paragraph, Row, Table, TableState, Wrap};
use ratatui::Frame;

use crate::audit;
use crate::impact::ImpactSeverity;
use crate::report::{self, ExportReport};
use crate::tui::{AppState, Tab};

const REPORT_FORMATS: [(&str, &str, &str); 7] = [
    ("html", "HTML (A4 Print)", "html"),
    ("pdf", "PDF (Browser)", "pdf"),
    ("md", "Markdown", "md"),
    ("sarif", "SARIF 2.1.0", "sarif"),
    ("csv", "CSV", "csv"),
    ("json", "JSON", "json"),
    ("text", "Text", "txt"),
];

const REPORT_WINDOWS: [&str; 5] = ["7d", "24h", "1h", "30d", "all"];

#[derive(Debug, Default)]
pub struct ReportTabState {
    pub format_idx: usize,
    pub window_idx: usize,
    pub selected: usize,
    pub snapshot: Option<ExportReport>,
    pub status: Option<String>,
}

impl ReportTabState {
    pub fn format_code(&self) -> &'static str {
        REPORT_FORMATS[self.format_idx].0
    }

    pub fn format_label(&self) -> &'static str {
        REPORT_FORMATS[self.format_idx].1
    }

    pub fn format_ext(&self) -> &'static str {
        REPORT_FORMATS[self.format_idx].2
    }

    pub fn window(&self) -> &'static str {
        REPORT_WINDOWS[self.window_idx]
    }

    pub fn ensure_loaded(&mut self, policy_path: &Path) {
        if self.snapshot.is_none() {
            self.refresh(policy_path);
        }
    }

    pub fn refresh(&mut self, policy_path: &Path) {
        match report::generate(policy_path, self.window()) {
            Ok(rep) => {
                let len = rep.incidents.len();
                self.selected = if len == 0 {
                    0
                } else {
                    self.selected.min(len - 1)
                };
                self.snapshot = Some(rep);
            }
            Err(err) => {
                self.status = Some(format!("Report error: {err}"));
            }
        }
    }

    pub fn cycle_format(&mut self, forward: bool) {
        let len = REPORT_FORMATS.len();
        self.format_idx = if forward {
            (self.format_idx + 1) % len
        } else {
            (self.format_idx + len - 1) % len
        };
        self.status = None;
    }

    pub fn cycle_window(&mut self, policy_path: &Path) {
        self.window_idx = (self.window_idx + 1) % REPORT_WINDOWS.len();
        self.selected = 0;
        self.status = None;
        self.refresh(policy_path);
    }

    pub fn export_to_dir(&mut self, policy_path: &Path, out_dir: &Path) -> PathBuf {
        self.refresh(policy_path);
        let stamp = audit::format_ts(audit::now_unix())
            .replace([':', ' '], "-")
            .replace('Z', "");
        let file_name = format!(
            "agent-gate-report-{}-{stamp}.{}",
            self.window(),
            self.format_ext()
        );
        let out_path = out_dir.join(file_name);
        if let Some(ref rep) = self.snapshot {
            match report::write_export(rep, self.format_code(), &out_path) {
                Ok(()) => {
                    self.status = Some(format!(
                        "Exported {} report -> {}",
                        self.format_label(),
                        out_path.display()
                    ));
                }
                Err(err) => {
                    self.status = Some(format!("Export failed: {err}"));
                }
            }
        }
        out_path
    }
}

pub fn handle_key(code: KeyCode, app: &mut AppState) {
    let policy_path = app.policy_path.clone();
    let count = app
        .report
        .snapshot
        .as_ref()
        .map(|r| r.incidents.len())
        .unwrap_or(0);
    match code {
        KeyCode::Char('f') | KeyCode::Right | KeyCode::Char('l') => app.report.cycle_format(true),
        KeyCode::Left | KeyCode::Char('h') => app.report.cycle_format(false),
        KeyCode::Char('w') => app.report.cycle_window(&policy_path),
        KeyCode::Char('e') | KeyCode::Enter => {
            let dir = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
            let _ = app.report.export_to_dir(&policy_path, &dir);
        }
        KeyCode::Down | KeyCode::Char('j') if count > 0 => {
            app.report.selected = app.report.selected.saturating_add(1).min(count - 1);
        }
        KeyCode::Up | KeyCode::Char('k') => {
            app.report.selected = app.report.selected.saturating_sub(1);
        }
        _ => {}
    }
}

pub fn draw_footer(frame: &mut Frame, area: Rect, app: &AppState) {
    let keys: Vec<(&str, &str)> = match app.tab {
        Tab::Guard => vec![
            ("1-4", "Tabs"),
            ("j/k", "Move"),
            ("f", "Action"),
            ("a", "Agent"),
            ("A", "Allow"),
            ("/", "Search"),
            ("p", if app.paused { "Resume" } else { "Pause" }),
            ("r", "Reload"),
            ("?", "About"),
            ("q", "Quit"),
        ],
        Tab::Tokens => vec![
            ("1-4", "Tabs"),
            ("h/l", "Pane"),
            ("j/k", "Move"),
            ("w", "Window"),
            ("b", "BG-only"),
            ("r", "Reload"),
            ("?", "About"),
            ("q", "Quit"),
        ],
        Tab::Settings => vec![
            ("1-4", "Tabs"),
            ("j/k", "Select"),
            ("←/→", "Adjust"),
            ("s", "Save"),
            ("?", "About"),
            ("q", "Quit"),
        ],
        Tab::Report => vec![
            ("1-4", "Tabs"),
            ("w", "Window"),
            ("←/→/f", "Format"),
            ("e/Enter", "Export"),
            ("j/k", "Select"),
            ("r", "Reload"),
            ("?", "About"),
            ("q", "Quit"),
        ],
    };
    let mut spans = Vec::new();
    for (k, label) in keys {
        spans.push(Span::styled(
            format!(" {k} "),
            Style::default()
                .fg(Color::White)
                .bg(Color::DarkGray)
                .add_modifier(Modifier::BOLD),
        ));
        spans.push(Span::styled(
            format!("{label} "),
            Style::default().fg(Color::Black).bg(Color::Cyan),
        ));
    }
    frame.render_widget(Paragraph::new(Line::from(spans)), area);
}

pub fn draw_report_tab(frame: &mut Frame, area: Rect, app: &AppState) {
    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(5), // posture & export controls
            Constraint::Min(8),    // OWASP summary + prevented incidents
            Constraint::Length(4), // remediation or export status
        ])
        .split(area);

    draw_summary_bar(frame, rows[0], app);

    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(38), Constraint::Percentage(62)])
        .split(rows[1]);
    draw_owasp_pane(frame, cols[0], app);
    draw_incidents_pane(frame, cols[1], app);
    draw_status_pane(frame, rows[2], app);
}

fn draw_summary_bar(frame: &mut Frame, area: Rect, app: &AppState) {
    let rep = app.report.snapshot.as_ref();
    let (grade_lbl, grade_col, chain_lbl, chain_col, counts) = match rep {
        Some(r) => {
            let g_col = match r.posture.grade {
                "A" | "B" => Color::Green,
                "C" => Color::Yellow,
                _ => Color::Red,
            };
            let c_lbl = if r.audit_chain.verified {
                format!(
                    "VERIFIED ({}/{})",
                    r.audit_chain.verified_lines, r.audit_chain.total_lines
                )
            } else {
                "FAILED".to_string()
            };
            let c_col = if r.audit_chain.verified {
                Color::Green
            } else {
                Color::Red
            };
            (
                format!("{} ({}/100)", r.posture.grade, r.posture.score),
                g_col,
                c_lbl,
                c_col,
                format!(
                    "Events: {} | Blocked: {} | Ask: {} | Tokens: {}",
                    r.total_guard_events, r.total_blocks, r.total_asks, r.total_tokens
                ),
            )
        }
        None => (
            "n/a".to_string(),
            Color::DarkGray,
            "not loaded".to_string(),
            Color::DarkGray,
            "Press r to load report snapshot".to_string(),
        ),
    };

    let lines = vec![
        Line::from(vec![
            Span::raw("Posture: "),
            Span::styled(
                grade_lbl,
                Style::default().fg(grade_col).add_modifier(Modifier::BOLD),
            ),
            Span::raw("   Audit Chain: "),
            Span::styled(
                chain_lbl,
                Style::default().fg(chain_col).add_modifier(Modifier::BOLD),
            ),
            Span::raw(format!("   {counts}")),
        ]),
        Line::from(vec![
            Span::raw("Window: "),
            Span::styled(
                format!(" {} ", app.report.window()),
                Style::default()
                    .fg(Color::Black)
                    .bg(Color::Cyan)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::raw(" (w)   Format: "),
            Span::styled(
                format!(" {} ", app.report.format_label()),
                Style::default()
                    .fg(Color::Black)
                    .bg(Color::Green)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::raw(" (←/→ or f)   "),
            Span::styled(
                "Press [e] or [Enter] to export to current folder",
                Style::default().fg(Color::Yellow),
            ),
        ]),
        Line::from(Span::styled(
            "Read-only export: works even while agent-gate.yaml is OS-locked.",
            Style::default().fg(Color::DarkGray),
        )),
    ];

    frame.render_widget(
        Paragraph::new(lines).block(
            Block::default()
                .borders(Borders::ALL)
                .title(" security audit report & export "),
        ),
        area,
    );
}

fn draw_owasp_pane(frame: &mut Frame, area: Rect, app: &AppState) {
    let lines: Vec<Line> = match app.report.snapshot.as_ref() {
        Some(r) if !r.owasp_summary.is_empty() => {
            let max_c = r.owasp_summary.iter().map(|b| b.count).max().unwrap_or(1);
            r.owasp_summary
                .iter()
                .map(|b| {
                    let filled = (b.count * 10).div_ceil(max_c).min(10);
                    let bar = format!("[{}{}]", "|".repeat(filled), ".".repeat(10 - filled));
                    Line::from(vec![
                        Span::styled(
                            format!("{:<6}", b.id),
                            Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
                        ),
                        Span::styled(bar, Style::default().fg(Color::Yellow)),
                        Span::raw(format!(" {:>2}  {}", b.count, b.title)),
                    ])
                })
                .collect()
        }
        _ => vec![Line::from(Span::styled(
            "No prevented incidents in selected window.",
            Style::default().fg(Color::DarkGray),
        ))],
    };
    frame.render_widget(
        Paragraph::new(lines).wrap(Wrap { trim: true }).block(
            Block::default()
                .borders(Borders::ALL)
                .title(" OWASP Agentic Top 10 "),
        ),
        area,
    );
}

fn draw_incidents_pane(frame: &mut Frame, area: Rect, app: &AppState) {
    let header = Row::new(vec!["SEV", "OWASP", "RULE", "HITS", "PREVENTED IMPACT"]).style(
        Style::default()
            .fg(Color::Black)
            .bg(Color::Cyan)
            .add_modifier(Modifier::BOLD),
    );
    let rows: Vec<Row> = app
        .report
        .snapshot
        .as_ref()
        .map(|r| {
            r.incidents
                .iter()
                .map(|inc| {
                    let sev_col = match inc.severity {
                        ImpactSeverity::Critical => Color::Red,
                        ImpactSeverity::High => Color::LightRed,
                        ImpactSeverity::Medium => Color::Yellow,
                        ImpactSeverity::Low => Color::Green,
                    };
                    Row::new(vec![
                        Cell::from(inc.severity.label())
                            .style(Style::default().fg(sev_col).add_modifier(Modifier::BOLD)),
                        Cell::from(inc.owasp_id.clone()),
                        Cell::from(inc.rule.clone()),
                        Cell::from(inc.count.to_string()),
                        Cell::from(inc.prevented_blast_radius.clone()),
                    ])
                })
                .collect()
        })
        .unwrap_or_default();

    let count = rows.len();
    let table = Table::new(
        rows,
        [
            Constraint::Length(9),
            Constraint::Length(6),
            Constraint::Length(22),
            Constraint::Length(5),
            Constraint::Min(20),
        ],
    )
    .header(header)
    .row_highlight_style(Style::default().add_modifier(Modifier::REVERSED))
    .block(
        Block::default()
            .borders(Borders::ALL)
            .title(format!(" prevented incidents ({count}) ")),
    );

    let mut state = TableState::default();
    if count > 0 {
        state.select(Some(app.report.selected.min(count - 1)));
    }
    frame.render_stateful_widget(table, area, &mut state);
}

fn draw_status_pane(frame: &mut Frame, area: Rect, app: &AppState) {
    let text = if let Some(msg) = &app.report.status {
        msg.clone()
    } else if let Some(inc) = app
        .report
        .snapshot
        .as_ref()
        .and_then(|r| r.incidents.get(app.report.selected))
    {
        format!(
            "target: {}\nremediation: {}",
            inc.sample_command, inc.remediation
        )
    } else {
        "Press [e] or [Enter] to write a redacted audit report file (HTML / PDF / MD / SARIF / CSV / JSON / TXT)."
            .to_string()
    };
    let color = if app
        .report
        .status
        .as_deref()
        .is_some_and(|s| s.starts_with("Exported "))
    {
        Color::Green
    } else if app
        .report
        .status
        .as_deref()
        .is_some_and(|s| s.contains("failed") || s.contains("error"))
    {
        Color::Red
    } else {
        Color::White
    };
    frame.render_widget(
        Paragraph::new(text)
            .style(Style::default().fg(color))
            .wrap(Wrap { trim: false })
            .block(
                Block::default()
                    .borders(Borders::ALL)
                    .title(" export status / remediation "),
            ),
        area,
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn report_tab_cycles_formats_windows_and_exports_even_when_locked() {
        let dir =
            std::env::temp_dir().join(format!("agent-gate-tui-report-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let policy = dir.join("agent-gate.yaml");
        let audit_path = dir.join("audit.jsonl");
        fs::write(&audit_path, "").unwrap();
        fs::write(
            &policy,
            format!(
                "version: 1\nmode: enforce\naudit:\n  path: {}\nrules:\n  - name: block-rm\n    pattern: 'rm -rf'\n    action: block\n    reason: destructive\n",
                audit_path.display()
            ),
        )
        .unwrap();

        let mut st = ReportTabState::default();
        assert_eq!(st.format_code(), "html");
        assert_eq!(st.window(), "7d");
        st.cycle_format(true);
        assert_eq!(st.format_code(), "pdf");
        st.cycle_format(false);
        assert_eq!(st.format_code(), "html");
        st.cycle_window(&policy);
        assert_eq!(st.window(), "24h");
        assert!(st.snapshot.is_some());

        // Export HTML and SARIF into temp dir and confirm non-empty valid files.
        let html_out = st.export_to_dir(&policy, &dir);
        assert!(html_out.exists());
        assert!(fs::read_to_string(&html_out)
            .unwrap()
            .contains("agent-gate Security Audit Report"));
        assert!(st.status.as_deref().unwrap_or("").starts_with("Exported "));

        st.format_idx = 3; // sarif
        let sarif_out = st.export_to_dir(&policy, &dir);
        assert!(sarif_out.exists());
        assert!(fs::read_to_string(&sarif_out)
            .unwrap()
            .contains("\"version\": \"2.1.0\""));

        let _ = fs::remove_dir_all(&dir);
    }
}
