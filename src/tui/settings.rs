//! `[3] Settings` tab and `?` Help & About modal overlay.

use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Cell, Clear, Paragraph, Row, Table, TableState, Wrap};
use ratatui::Frame;

use crate::traffic;

use super::AppState;

pub(super) const SETTING_LABELS: [&str; 13] = [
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

pub(super) fn draw_settings_tab(frame: &mut Frame, area: Rect, app: &AppState) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(4),
            Constraint::Min(10),
            Constraint::Length(3),
        ])
        .split(area);

    frame.render_widget(
        Paragraph::new(vec![
            policy_lock_line(app),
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

    let table = Table::new(
        settings_rows(app),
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

fn policy_lock_line(app: &AppState) -> Line<'static> {
    if app.policy_locked && app.human_auto_relock {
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
    }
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

pub(super) fn draw_about_modal(frame: &mut Frame) {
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
