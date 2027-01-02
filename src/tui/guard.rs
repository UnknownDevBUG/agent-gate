//! Primary Live Monitor `[1] Guard` tab rendering and shared agent/action styles.

use std::collections::BTreeMap;

use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Cell, Paragraph, Row, Table, TableState, Wrap};
use ratatui::Frame;

use crate::audit;

use super::AppState;

pub fn agent_style(agent: &str) -> Style {
    match agent {
        "claude" => Style::default()
            .fg(Color::Cyan)
            .add_modifier(Modifier::BOLD),
        "cursor" => Style::default()
            .fg(Color::Magenta)
            .add_modifier(Modifier::BOLD),
        "gemini" => Style::default()
            .fg(Color::Blue)
            .add_modifier(Modifier::BOLD),
        "antigravity" | "windsurf" => Style::default()
            .fg(Color::LightCyan)
            .add_modifier(Modifier::BOLD),
        "codex" => Style::default()
            .fg(Color::LightYellow)
            .add_modifier(Modifier::BOLD),
        "deepseek" | "ollama" | "qwen" | "llama" => Style::default()
            .fg(Color::LightMagenta)
            .add_modifier(Modifier::BOLD),
        "mcp-proxy" => Style::default().fg(Color::LightGreen),
        "shell-wrap" => Style::default().fg(Color::Yellow),
        _ => Style::default().fg(Color::Gray),
    }
}

pub(super) fn draw_guard_tab(frame: &mut Frame, area: Rect, app: &AppState) {
    let layout = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(7),
            Constraint::Min(8),
            Constraint::Length(5),
        ])
        .split(area);

    draw_header(frame, layout[0], app);
    draw_table(frame, layout[1], app);
    draw_detail(frame, layout[2], app);
}

fn action_style(action: &str) -> Style {
    match action {
        "block" => Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
        "ask" | "warn" => Style::default()
            .fg(Color::Yellow)
            .add_modifier(Modifier::BOLD),
        "allow" => Style::default().fg(Color::Green),
        _ => Style::default(),
    }
}

fn ascii_meter(count: usize, total: usize, width: usize) -> String {
    let filled = (count * width + total / 2)
        .checked_div(total)
        .unwrap_or(0)
        .min(width);
    format!(
        "[{}{}]",
        "|".repeat(filled),
        ".".repeat(width.saturating_sub(filled))
    )
}

fn draw_header(frame: &mut Frame, area: Rect, app: &AppState) {
    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage(38),
            Constraint::Percentage(34),
            Constraint::Percentage(28),
        ])
        .split(area);
    draw_monitor_panel(frame, cols[0], app);
    draw_agent_breakdown_panel(frame, cols[1], app);
    draw_shields_panel(frame, cols[2], app);
}

fn draw_monitor_panel(frame: &mut Frame, area: Rect, app: &AppState) {
    let total = app.entries.len();
    let blocks = app.entries.iter().filter(|e| e.action == "block").count();
    let asks = app
        .entries
        .iter()
        .filter(|e| e.action == "ask" || e.action == "warn")
        .count();
    let allows = app.entries.iter().filter(|e| e.action == "allow").count();
    let pct = |n: usize| (n * 100).checked_div(total).unwrap_or(0);
    let rss_str = app
        .meta
        .rss_kb
        .map(|kb| format!("{:.1} MB", kb as f64 / 1024.0))
        .unwrap_or_else(|| "n/a".to_string());
    let mode_color = if app.meta.mode == "enforce" {
        Color::Green
    } else {
        Color::Yellow
    };
    let (live_lbl, live_bg) = if app.paused {
        (" PAUSED ", Color::Yellow)
    } else {
        (" LIVE ", Color::Green)
    };
    let meter_row = |lbl: &'static str, cnt: usize, color: Color| {
        Line::from(vec![
            Span::styled(lbl, Style::default().fg(color).add_modifier(Modifier::BOLD)),
            Span::styled(ascii_meter(cnt, total, 10), Style::default().fg(color)),
            Span::raw(format!(" {:>3}% ({cnt})", pct(cnt))),
        ])
    };
    let meters = vec![
        Line::from(vec![
            Span::styled(
                live_lbl,
                Style::default()
                    .fg(Color::Black)
                    .bg(live_bg)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::raw(" mode:"),
            Span::styled(
                app.meta.mode.to_uppercase(),
                Style::default().fg(mode_color).add_modifier(Modifier::BOLD),
            ),
            Span::raw(format!(
                "  ast:{}  self:{}",
                if cfg!(feature = "ast") { "on" } else { "off" },
                if app.meta.self_protect { "on" } else { "off" }
            )),
        ]),
        meter_row("BLK ", blocks, Color::Red),
        meter_row("ASK ", asks, Color::Yellow),
        meter_row("ALW ", allows, Color::Green),
        Line::from(Span::styled(
            format!("RSS:{rss_str} | Idle:0 MB | Rules:{}", app.meta.rules_count),
            Style::default().fg(Color::Gray),
        )),
    ];
    frame.render_widget(
        Paragraph::new(meters).block(
            Block::default()
                .borders(Borders::ALL)
                .title(" agent-gate monitor "),
        ),
        area,
    );
}

fn draw_agent_breakdown_panel(frame: &mut Frame, area: Rect, app: &AppState) {
    let total = app.entries.len();
    let mut by_agent: BTreeMap<&str, (usize, usize)> = BTreeMap::new();
    for e in &app.entries {
        let stat = by_agent.entry(e.agent.as_str()).or_insert((0, 0));
        stat.0 += 1;
        if e.action == "block" {
            stat.1 += 1;
        }
    }
    let mut sorted: Vec<(&str, usize, usize)> = by_agent
        .into_iter()
        .map(|(a, (tot, blk))| (a, tot, blk))
        .collect();
    sorted.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(b.0)));

    let mut provider_lines: Vec<Line> = sorted
        .into_iter()
        .take(5)
        .map(|(agent, cnt, blk)| {
            Line::from(vec![
                Span::styled(format!("{agent:<10} "), agent_style(agent)),
                Span::styled(ascii_meter(cnt, total, 8), Style::default().fg(Color::Cyan)),
                Span::raw(format!(" {:>3} ", cnt)),
                Span::styled(format!("({blk} blk)"), Style::default().fg(Color::Red)),
            ])
        })
        .collect();
    if provider_lines.is_empty() {
        provider_lines.push(Line::from(Span::styled(
            "waiting for agent events...",
            Style::default().fg(Color::Gray),
        )));
    }
    frame.render_widget(
        Paragraph::new(provider_lines).block(
            Block::default()
                .borders(Borders::ALL)
                .title(" by agent / model "),
        ),
        area,
    );
}

fn draw_shields_panel(frame: &mut Frame, area: Rect, app: &AppState) {
    let mut sorted_conns: Vec<&(String, bool, bool)> =
        app.meta.connectors.connectors.iter().collect();
    sorted_conns.sort_by_key(|(_, detected, hooked)| (!*hooked, !*detected));
    let detected_total = sorted_conns.iter().filter(|(_, d, _)| *d).count();
    let hooked_total = sorted_conns.iter().filter(|(_, d, h)| *d && *h).count();
    let mut conn_lines: Vec<Line> = sorted_conns
        .into_iter()
        .take(3)
        .map(|(name, detected, hooked)| {
            let (dot, st, col) = if *hooked {
                ("● ", "hooked", Color::Green)
            } else if *detected {
                ("◐ ", "unhooked", Color::Yellow)
            } else {
                ("○ ", "absent", Color::DarkGray)
            };
            Line::from(vec![
                Span::styled(dot, Style::default().fg(col)),
                Span::raw(format!("{name:<11} ")),
                Span::styled(st, Style::default().fg(col)),
            ])
        })
        .collect();
    let shims = app.meta.connectors.shield_shims;
    let (shield_dot, shield_col, shield_lbl) = if shims > 0 {
        ("● ", Color::Green, format!("active ({shims} shims)"))
    } else {
        ("○ ", Color::DarkGray, "off (shield enable)".to_string())
    };
    conn_lines.push(Line::from(vec![
        Span::styled(shield_dot, Style::default().fg(shield_col)),
        Span::raw("Univ Shield "),
        Span::styled(shield_lbl, Style::default().fg(shield_col)),
    ]));
    let (mw, mt) = (
        app.meta.connectors.mcp_wrapped,
        app.meta.connectors.mcp_total,
    );
    let mcp_col = if mt > 0 && mw == mt {
        Color::Green
    } else if mt > 0 {
        Color::Yellow
    } else {
        Color::DarkGray
    };
    let mcp_label = if detected_total > 3 {
        format!("{mw}/{mt} ({hooked_total}/{detected_total} hooks)")
    } else {
        format!("{mw}/{mt}")
    };
    conn_lines.push(Line::from(vec![
        Span::styled("● ", Style::default().fg(mcp_col)),
        Span::raw("MCP Proxy   "),
        Span::styled(mcp_label, Style::default().fg(mcp_col)),
    ]));
    frame.render_widget(
        Paragraph::new(conn_lines).block(Block::default().borders(Borders::ALL).title(" shields ")),
        area,
    );
}

fn draw_table(frame: &mut Frame, area: Rect, app: &AppState) {
    let visible = app.visible();
    let act_lbl = app.active_action_filter().unwrap_or("all");
    let agt_lbl = app
        .active_agent_filter()
        .unwrap_or_else(|| "all".to_string());
    let search_lbl = if app.searching {
        format!(" | search: {}_", app.query)
    } else if !app.query.is_empty() {
        format!(" | search: {}", app.query)
    } else {
        String::new()
    };

    let header = Row::new(vec![
        "TIME (UTC)",
        "AGENT",
        "TOOL",
        "ACT",
        "RULE",
        "MS",
        "COMMAND",
    ])
    .style(
        Style::default()
            .fg(Color::Black)
            .bg(Color::Cyan)
            .add_modifier(Modifier::BOLD),
    );

    let rows: Vec<Row> = visible
        .iter()
        .map(|entry| {
            let full_ts = audit::format_ts(entry.ts);
            let short_ts = full_ts.get(5..19).unwrap_or(&full_ts).to_string();
            let ms = entry
                .latency_ms
                .map(|v| format!("{v}ms"))
                .unwrap_or_else(|| "-".to_string());
            Row::new(vec![
                Cell::from(short_ts),
                Cell::from(entry.agent.clone()).style(agent_style(&entry.agent)),
                Cell::from(entry.tool.clone()),
                Cell::from(entry.action.to_uppercase()).style(action_style(&entry.action)),
                Cell::from(entry.rule.clone()),
                Cell::from(ms),
                Cell::from(entry.command.clone()),
            ])
        })
        .collect();

    let table = Table::new(
        rows,
        [
            Constraint::Length(15),
            Constraint::Length(10),
            Constraint::Length(9),
            Constraint::Length(6),
            Constraint::Length(22),
            Constraint::Length(5),
            Constraint::Min(24),
        ],
    )
    .header(header)
    .row_highlight_style(Style::default().add_modifier(Modifier::REVERSED))
    .block(Block::default().borders(Borders::ALL).title(format!(
        " live events: {}/{} [act:{act_lbl} | agent:{agt_lbl}{search_lbl}] ",
        visible.len(),
        app.entries.len()
    )));

    let mut state = TableState::default();
    if !visible.is_empty() {
        state.select(Some(app.selected.min(visible.len() - 1)));
    }
    frame.render_stateful_widget(table, area, &mut state);
}

fn draw_detail(frame: &mut Frame, area: Rect, app: &AppState) {
    let visible = app.visible();
    let detail_text = visible
        .get(app.selected)
        .map(|e| {
            let ms = e
                .latency_ms
                .map(|v| format!("{v}ms"))
                .unwrap_or_else(|| "-".to_string());
            let status_line = app
                .status_msg
                .as_deref()
                .map(|m| format!("\nstatus: {m}"))
                .unwrap_or_default();
            format!(
                "agent: {} ({})  tool: {}  action: {} (mode={}, {ms})  rule: {}\nreason: {}\ncommand: {}{status_line}",
                e.agent, e.source, e.tool, e.action, e.mode, e.rule, e.reason, e.command
            )
        })
        .unwrap_or_else(|| {
            app.status_msg
                .clone()
                .unwrap_or_else(|| "no matching audit entries".to_string())
        });
    let detail = Paragraph::new(detail_text)
        .wrap(Wrap { trim: false })
        .block(Block::default().borders(Borders::ALL).title(" detail "));
    frame.render_widget(detail, area);
}
