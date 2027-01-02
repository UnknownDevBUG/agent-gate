//! Shared tab bar and `[2] Tokens & Traffic` Live Monitor tab rendering.

use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Cell, Paragraph, Row, Table, TableState, Wrap};
use ratatui::Frame;

use crate::audit;
use crate::traffic::{self, TrafficRecord};

use super::{agent_style, AppState, Tab};

pub(super) fn draw_tab_bar(frame: &mut Frame, area: Rect, app: &AppState) {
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

pub(super) fn draw_tokens_tab(frame: &mut Frame, area: Rect, app: &AppState) {
    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(5),
            Constraint::Min(8),
            Constraint::Length(4),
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
    let cyan = Style::default()
        .fg(Color::Cyan)
        .add_modifier(Modifier::BOLD);

    let lines = vec![
        Line::from(vec![
            Span::styled("1h: ", cyan),
            Span::raw(format!(
                "{} tok ({} calls)   ",
                traffic::format_tokens(w.tokens_1h),
                w.calls_1h
            )),
            Span::styled("24h: ", cyan),
            Span::raw(format!(
                "{} tok ({} calls)   ",
                traffic::format_tokens(w.tokens_24h),
                w.calls_24h
            )),
            Span::styled("7d: ", cyan),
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
