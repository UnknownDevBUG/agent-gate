//! Secondary Live Monitor tabs (`2: Tokens & Traffic`, `3: Settings`) and `?` Help & About modal.

use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Cell, Clear, Paragraph, Row, Table, TableState, Wrap};
use ratatui::Frame;

use crate::audit;
use crate::traffic::{self, TrafficRecord};
use crate::tui::{agent_style, AppState, Tab};

pub const SETTING_LABELS: [&str; 13] = [
    "mode",
    "autonomy",
    "approval.local",
    "self_protect",
    "workspace_only",
    "circuit.max_repeats",
    "audit.max_days",
    "audit.max_mb",
    "traffic.max_days",
    "traffic.max_mb",
    "traffic.idle_mins",
    "traffic.hourly_cap",
    "traffic.daily_cap",
];

pub fn draw_tab_bar(frame: &mut Frame, area: Rect, app: &AppState) {
    let tab_span = |tab: Tab, label: &str| {
        if app.tab == tab {
            Span::styled(
                format!(" {label} "),
                Style::default()
                    .fg(Color::Black)
                    .bg(Color::Cyan)
                    .add_modifier(Modifier::BOLD),
            )
        } else {
            Span::styled(format!(" {label} "), Style::default().fg(Color::Gray))
        }
    };
    let lock_badge = if app.policy_locked {
        Span::styled(
            " LOCKED ",
            Style::default()
                .fg(Color::White)
                .bg(Color::Red)
                .add_modifier(Modifier::BOLD),
        )
    } else {
        Span::raw("")
    };
    let line = Line::from(vec![
        tab_span(Tab::Guard, "[1] Guard"),
        Span::raw(" "),
        tab_span(Tab::Tokens, "[2] Tokens & Traffic"),
        Span::raw(" "),
        tab_span(Tab::Settings, "[3] Settings"),
        Span::raw(" "),
        tab_span(Tab::Report, "[4] Report"),
        Span::raw("  "),
        lock_badge,
        Span::raw("   "),
        Span::styled(
            format!("agent-gate v{}  [?] About", env!("CARGO_PKG_VERSION")),
            Style::default().fg(Color::DarkGray),
        ),
    ]);
    frame.render_widget(Paragraph::new(line), area);
}

pub fn draw_tokens_tab(frame: &mut Frame, area: Rect, app: &AppState) {
    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(5), // time-window & background-burn telemetry strip
            Constraint::Min(8),    // 2-pane agent list + request feed
            Constraint::Length(4), // selected request detail
        ])
        .split(area);

    draw_token_header(frame, rows[0], app);

    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(34), Constraint::Percentage(66)])
        .split(rows[1]);
    draw_token_agents_pane(frame, cols[0], app);
    draw_token_requests_pane(frame, cols[1], app);
    draw_token_detail(frame, rows[2], app);
}

fn draw_token_header(frame: &mut Frame, area: Rect, app: &AppState) {
    let now = audit::now_unix();
    let w = traffic::summarize_windows(&app.traffic, now);
    let win_lbl = app.token_window.label();
    let bg_lbl = if app.token_bg_only { "ON" } else { "off" };
    let bg_style = if w.bg_calls_24h > 0 {
        Style::default().fg(Color::Red).add_modifier(Modifier::BOLD)
    } else {
        Style::default().fg(Color::Green)
    };

    let lines =
        vec![
        Line::from(vec![
            Span::styled("1h: ", Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD)),
            Span::raw(format!(
                "{} tok ({} calls)   ",
                traffic::format_tokens(w.tokens_1h),
                w.calls_1h
            )),
            Span::styled("24h: ", Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD)),
            Span::raw(format!(
                "{} tok ({} calls)   ",
                traffic::format_tokens(w.tokens_24h),
                w.calls_24h
            )),
            Span::styled("7d: ", Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD)),
            Span::raw(format!(
                "{} tok ({} calls)",
                traffic::format_tokens(w.tokens_7d),
                w.calls_7d
            )),
        ]),
        Line::from(vec![
            Span::styled("BG idle burn (24h) - ", bg_style),
            Span::styled(
                format!(
                    "{} tok ({} calls, idle>{}m)",
                    traffic::format_tokens(w.bg_tokens_24h),
                    w.bg_calls_24h,
                    app.config.traffic.idle_mins
                ),
                bg_style,
            ),
            Span::raw(format!(
                "   | window:{win_lbl}  bg-only:{bg_lbl}  retention:{}d/{}MB",
                app.config.traffic.max_days, app.config.traffic.max_mb
            )),
        ]),
        Line::from(Span::styled(
            "Sources: local session logs (zero-daemon) + optional `agent-gate proxy` (127.0.0.1)",
            Style::default().fg(Color::DarkGray),
        )),
    ];
    frame.render_widget(
        Paragraph::new(lines).block(
            Block::default()
                .borders(Borders::ALL)
                .title(" token & background traffic summary "),
        ),
        area,
    );
}

fn draw_token_agents_pane(frame: &mut Frame, area: Rect, app: &AppState) {
    let scoped = app.windowed_traffic();
    let summaries = traffic::summarize_by_agent(&scoped);
    let total_tok: u64 = summaries.iter().map(|s| s.total_tokens()).sum();
    let total_bg: usize = summaries.iter().map(|s| s.bg_calls).sum();

    let border_style = if !app.token_pane_right {
        Style::default().fg(Color::Cyan)
    } else {
        Style::default().fg(Color::DarkGray)
    };

    let header = Row::new(vec!["AGENT / APP", "CALLS", "TOKENS", "BG"]).style(
        Style::default()
            .fg(Color::Black)
            .bg(Color::Cyan)
            .add_modifier(Modifier::BOLD),
    );
    let mut rows = vec![Row::new(vec![
        Cell::from("(all)").style(Style::default().add_modifier(Modifier::BOLD)),
        Cell::from(scoped.len().to_string()),
        Cell::from(traffic::format_tokens(total_tok)),
        Cell::from(total_bg.to_string()).style(if total_bg > 0 {
            Style::default().fg(Color::Red)
        } else {
            Style::default().fg(Color::DarkGray)
        }),
    ])];
    for s in &summaries {
        rows.push(Row::new(vec![
            Cell::from(s.agent.clone()).style(agent_style(&s.agent)),
            Cell::from(s.calls.to_string()),
            Cell::from(traffic::format_tokens(s.total_tokens())),
            Cell::from(s.bg_calls.to_string()).style(if s.bg_calls > 0 {
                Style::default().fg(Color::Red).add_modifier(Modifier::BOLD)
            } else {
                Style::default().fg(Color::DarkGray)
            }),
        ]));
    }

    let table = Table::new(
        rows,
        [
            Constraint::Min(11),
            Constraint::Length(6),
            Constraint::Length(8),
            Constraint::Length(4),
        ],
    )
    .header(header)
    .row_highlight_style(Style::default().add_modifier(Modifier::REVERSED))
    .block(
        Block::default()
            .borders(Borders::ALL)
            .border_style(border_style)
            .title(" agents / apps "),
    );
    let mut state = TableState::default();
    state.select(Some(app.token_agent_idx.min(summaries.len())));
    frame.render_stateful_widget(table, area, &mut state);
}

fn draw_token_requests_pane(frame: &mut Frame, area: Rect, app: &AppState) {
    let visible = app.visible_traffic();
    let border_style = if app.token_pane_right {
        Style::default().fg(Color::Cyan)
    } else {
        Style::default().fg(Color::DarkGray)
    };
    let header = Row::new(vec![
        "TIME", "SRC", "AGENT", "MODEL", "IN/OUT", "FLAG", "ENDPOINT",
    ])
    .style(
        Style::default()
            .fg(Color::Black)
            .bg(Color::Cyan)
            .add_modifier(Modifier::BOLD),
    );

    let rows: Vec<Row> = visible
        .iter()
        .map(|r| {
            let full_ts = audit::format_ts(r.ts);
            let short_ts = full_ts.get(5..19).unwrap_or(&full_ts).to_string();
            let tok = format!(
                "{}/{}",
                traffic::format_tokens(r.input_tokens),
                traffic::format_tokens(r.output_tokens)
            );
            let (flag, flag_style) = if r.background {
                (
                    "[BG]",
                    Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
                )
            } else {
                ("-", Style::default().fg(Color::DarkGray))
            };
            Row::new(vec![
                Cell::from(short_ts),
                Cell::from(if r.source == "proxy" { "prx" } else { "log" }),
                Cell::from(r.agent.clone()).style(agent_style(&r.agent)),
                Cell::from(r.model.clone()),
                Cell::from(tok),
                Cell::from(flag).style(flag_style),
                Cell::from(r.endpoint.clone()),
            ])
        })
        .collect();

    let table = Table::new(
        rows,
        [
            Constraint::Length(14),
            Constraint::Length(4),
            Constraint::Length(10),
            Constraint::Length(16),
            Constraint::Length(12),
            Constraint::Length(5),
            Constraint::Min(14),
        ],
    )
    .header(header)
    .row_highlight_style(Style::default().add_modifier(Modifier::REVERSED))
    .block(
        Block::default()
            .borders(Borders::ALL)
            .border_style(border_style)
            .title(format!(" requests ({}) ", visible.len())),
    );
    let mut state = TableState::default();
    if !visible.is_empty() {
        state.select(Some(app.token_row_idx.min(visible.len() - 1)));
    }
    frame.render_stateful_widget(table, area, &mut state);
}

fn draw_token_detail(frame: &mut Frame, area: Rect, app: &AppState) {
    let visible = app.visible_traffic();
    let text = visible
        .get(app.token_row_idx)
        .map(|r: &&TrafficRecord| {
            format!(
                "agent: {}  provider: {}  model: {}  source: {}  status: {}  latency: {}ms{}\nendpoint: {}  in: {}  out: {}  cache: {}  total: {} tok  bytes: {}",
                r.agent,
                r.provider,
                r.model,
                r.source,
                r.status,
                r.latency_ms,
                if r.background { "  [BACKGROUND IDLE BURN]" } else { "" },
                r.endpoint,
                r.input_tokens,
                r.output_tokens,
                r.cache_tokens,
                r.total_tokens(),
                r.bytes
            )
        })
        .unwrap_or_else(|| {
            "no token/traffic entries yet: start `agent-gate proxy` or use a hooked CLI agent".to_string()
        });
    frame.render_widget(
        Paragraph::new(text).wrap(Wrap { trim: false }).block(
            Block::default()
                .borders(Borders::ALL)
                .title(" request detail "),
        ),
        area,
    );
}

pub fn draw_settings_tab(frame: &mut Frame, area: Rect, app: &AppState) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(4),
            Constraint::Min(10),
            Constraint::Length(3),
        ])
        .split(area);

    let lock_line = if app.policy_locked && app.human_auto_relock {
        Line::from(vec![
            Span::styled(
                " [LOCKED AUTO-RELOCK] ",
                Style::default()
                    .fg(Color::Black)
                    .bg(Color::Yellow)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::raw(format!(
                " {}: read-only for AI; press s to unlock, save, and re-lock.{}",
                app.policy_path.display(),
                if app.settings_dirty { " (unsaved)" } else { "" }
            )),
        ])
    } else if app.policy_locked {
        Line::from(vec![
            Span::styled(
                " [LOCKED] ",
                Style::default()
                    .fg(Color::White)
                    .bg(Color::Red)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::raw(format!(
                " {}: read-only at OS level. Run `agent-gate unlock` to edit.",
                app.policy_path.display()
            )),
        ])
    } else {
        Line::from(vec![
            Span::styled(
                " [WRITABLE] ",
                Style::default()
                    .fg(Color::Black)
                    .bg(Color::Green)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::raw(format!(
                " {}  {}",
                app.policy_path.display(),
                if app.settings_dirty {
                    "(unsaved: press s to save)"
                } else {
                    "(in sync)"
                }
            )),
        ])
    };
    frame.render_widget(
        Paragraph::new(vec![
            lock_line,
            Line::from(Span::styled(
                "Use j/k to select, Left/Right or Enter to adjust, s to save to agent-gate.yaml.",
                Style::default().fg(Color::Gray),
            )),
        ])
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(" policy status "),
        ),
        chunks[0],
    );

    let rows = settings_rows(app);

    let table = Table::new(
        rows,
        [
            Constraint::Length(20),
            Constraint::Length(14),
            Constraint::Min(30),
        ],
    )
    .header(
        Row::new(vec!["SETTING", "VALUE", "DESCRIPTION"]).style(
            Style::default()
                .fg(Color::Black)
                .bg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        ),
    )
    .row_highlight_style(Style::default().add_modifier(Modifier::REVERSED))
    .block(
        Block::default()
            .borders(Borders::ALL)
            .title(" runtime & retention settings "),
    );
    let mut state = TableState::default();
    state.select(Some(app.settings_idx.min(SETTING_LABELS.len() - 1)));
    frame.render_stateful_widget(table, chunks[1], &mut state);

    let msg = app.status_msg.as_deref().unwrap_or(
        "Tip: press s to save (auto-unlocks and re-locks in interactive human terminals).",
    );
    frame.render_widget(
        Paragraph::new(msg).block(Block::default().borders(Borders::ALL).title(" status ")),
        chunks[2],
    );
}

fn settings_rows(app: &AppState) -> Vec<Row<'static>> {
    let fmt_cap = |v: u64| {
        if v == 0 {
            "unlimited".to_string()
        } else {
            format!("{} tok", traffic::format_tokens(v))
        }
    };
    let cfg = &app.config;
    let local = cfg
        .approval
        .as_ref()
        .map(|a| a.local.as_str())
        .unwrap_or("off");
    let values = [
        (
            cfg.mode.as_str().to_string(),
            "enforce blocks/asks; observe logs only",
        ),
        (
            cfg.autonomy.as_str().to_string(),
            "l0 read-only | l1 supervised | l2 guarded | l3 auto-allow ask",
        ),
        (
            local.to_string(),
            "native desktop popup dialog on ASK (auto | off)",
        ),
        (
            cfg.self_protect.to_string(),
            "block AI attempts to unhook, unlock, or edit policy",
        ),
        (
            cfg.workspace_only.to_string(),
            "block Write/Edit targeting files outside current workspace",
        ),
        (
            format!(
                "{} / {}s",
                cfg.circuit_breaker.max_repeats, cfg.circuit_breaker.window_secs
            ),
            "stop runaway command loops repeating N times (0 = off)",
        ),
        (
            format!("{} days", cfg.audit.max_days),
            "auto-drop audit entries older than N days (0 = off)",
        ),
        (
            format!("{} MB", cfg.audit.max_mb),
            "cap audit.jsonl size; oldest lines trimmed first (0 = off)",
        ),
        (
            format!("{} days", cfg.traffic.max_days),
            "auto-drop traffic entries older than N days (0 = off)",
        ),
        (
            format!("{} MB", cfg.traffic.max_mb),
            "cap traffic.jsonl size; oldest lines trimmed first (0 = off)",
        ),
        (
            format!("{} mins", cfg.traffic.idle_mins),
            "flag outbound API calls as [BG] after N idle mins (0 = off)",
        ),
        (
            fmt_cap(cfg.traffic.hourly_token_limit),
            "hard 1h token cap for proxy -> HTTP 429 when hit (0 = off)",
        ),
        (
            fmt_cap(cfg.traffic.daily_token_limit),
            "hard 24h token cap for proxy -> HTTP 429 when hit (0 = off)",
        ),
    ];
    let key_style = Style::default()
        .fg(Color::Cyan)
        .add_modifier(Modifier::BOLD);
    SETTING_LABELS
        .iter()
        .zip(values)
        .map(|(k, (v, desc))| {
            Row::new(vec![
                Cell::from(*k).style(key_style),
                Cell::from(v).style(Style::default().fg(Color::Yellow)),
                Cell::from(desc).style(Style::default().fg(Color::Gray)),
            ])
        })
        .collect()
}

pub fn draw_about_modal(frame: &mut Frame) {
    let area = centered_rect(68, 17, frame.area());
    frame.render_widget(Clear, area);
    let lines = vec![
        Line::from(vec![
            Span::styled(
                format!("agent-gate v{}", env!("CARGO_PKG_VERSION")),
                Style::default()
                    .fg(Color::Cyan)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::raw(" :  Single-binary AI agent security gate & token monitor"),
        ]),
        Line::from(""),
        Line::from(vec![
            Span::styled("Author:  ", Style::default().fg(Color::Gray)),
            Span::styled(
                "UnknownDevBUG (tichakorn khunyai)",
                Style::default().fg(Color::White),
            ),
        ]),
        Line::from(vec![
            Span::styled("License: ", Style::default().fg(Color::Gray)),
            Span::raw("Apache-2.0 (LICENSE + NOTICE)"),
        ]),
        Line::from(vec![
            Span::styled("Repo:    ", Style::default().fg(Color::Gray)),
            Span::styled(
                "https://github.com/UnknownDevBUG/agent-gate",
                Style::default().fg(Color::Cyan),
            ),
        ]),
        Line::from(""),
        Line::from(Span::styled(
            "Keybindings:",
            Style::default()
                .fg(Color::Yellow)
                .add_modifier(Modifier::BOLD),
        )),
        Line::from("  1-4 / Tab         Switch tabs (Guard / Tokens / Settings / Report)"),
        Line::from("  j / k / Arrows    Move selection (h/l switches panes in Tokens)"),
        Line::from("  f / a / / / c     Filter action, agent, search, clear (Guard)"),
        Line::from("  w / b             Cycle time window / [BG] only (Tokens & Report)"),
        Line::from("  Left/Right / s/e  Adjust & save (Settings) / format & export (Report)"),
        Line::from("  p / r / ? / q     Pause live poll / Reload / Help & About / Quit"),
    ];
    frame.render_widget(
        Paragraph::new(lines).wrap(Wrap { trim: false }).block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(Style::default().fg(Color::Cyan))
                .title(" Help & About (press ? or Esc to close) "),
        ),
        area,
    );
}

fn centered_rect(width: u16, height: u16, r: Rect) -> Rect {
    let w = width.min(r.width.saturating_sub(4));
    let h = height.min(r.height.saturating_sub(2));
    let x = r.x + (r.width.saturating_sub(w)) / 2;
    let y = r.y + (r.height.saturating_sub(h)) / 2;
    Rect::new(x, y, w, h)
}
