use std::fs;
use std::io::Stdout;
use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result};
use crossterm::event::{self, Event, KeyCode, KeyEventKind};
use crossterm::{execute, terminal};
use ratatui::backend::CrosstermBackend;
use ratatui::layout::{Constraint, Direction, Layout};
use ratatui::style::{Color, Modifier, Style};
use ratatui::widgets::{Block, Borders, Cell, Paragraph, Row, Table, TableState, Wrap};
use ratatui::{Frame, Terminal};
use serde_json::Value;

use crate::audit;

const FILTERS: [Option<&str>; 5] = [
    None,
    Some("block"),
    Some("ask"),
    Some("warn"),
    Some("allow"),
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub ts: u64,
    pub action: String,
    pub mode: String,
    pub rule: String,
    pub reason: String,
    pub command: String,
}

/// Load audit entries newest-first so operators immediately see recent activity.
pub fn load(path: &Path) -> Vec<Entry> {
    let Ok(text) = fs::read_to_string(path) else {
        return Vec::new();
    };
    let mut entries: Vec<Entry> = text
        .lines()
        .filter(|line| !line.trim().is_empty())
        .filter_map(|line| {
            let value: Value = serde_json::from_str(line).ok()?;
            Some(Entry {
                ts: value.get("ts").and_then(Value::as_u64).unwrap_or(0),
                action: value
                    .get("action")
                    .and_then(Value::as_str)
                    .unwrap_or("?")
                    .to_string(),
                mode: value
                    .get("mode")
                    .and_then(Value::as_str)
                    .unwrap_or("-")
                    .to_string(),
                rule: value
                    .get("rule")
                    .and_then(Value::as_str)
                    .unwrap_or("-")
                    .to_string(),
                reason: value
                    .get("reason")
                    .and_then(Value::as_str)
                    .unwrap_or("-")
                    .to_string(),
                command: value
                    .get("command")
                    .and_then(Value::as_str)
                    .unwrap_or("-")
                    .to_string(),
            })
        })
        .collect();
    entries.reverse();
    entries
}

/// RAII guard so raw mode and alternate screen are always restored, even on error or panic.
struct TerminalGuard;

impl TerminalGuard {
    fn enter() -> Result<Self> {
        terminal::enable_raw_mode()?;
        if let Err(err) = execute!(std::io::stdout(), terminal::EnterAlternateScreen) {
            let _ = terminal::disable_raw_mode();
            return Err(err.into());
        }
        Ok(Self)
    }
}

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        let _ = terminal::disable_raw_mode();
        let _ = execute!(std::io::stdout(), terminal::LeaveAlternateScreen);
    }
}

struct AppState {
    entries: Vec<Entry>,
    filter_idx: usize,
    query: String,
    searching: bool,
    selected: usize,
}

impl AppState {
    fn new(entries: Vec<Entry>) -> Self {
        Self {
            entries,
            filter_idx: 0,
            query: String::new(),
            searching: false,
            selected: 0,
        }
    }

    fn active_filter(&self) -> Option<&'static str> {
        FILTERS[self.filter_idx]
    }

    fn visible(&self) -> Vec<&Entry> {
        let filter = self.active_filter();
        let q = self.query.to_ascii_lowercase();
        self.entries
            .iter()
            .filter(|e| filter.map_or(true, |want| e.action.eq_ignore_ascii_case(want)))
            .filter(|e| {
                q.is_empty()
                    || e.command.to_ascii_lowercase().contains(&q)
                    || e.rule.to_ascii_lowercase().contains(&q)
                    || e.reason.to_ascii_lowercase().contains(&q)
            })
            .collect()
    }

    fn clamp_selection(&mut self) {
        let count = self.visible().len();
        if count == 0 {
            self.selected = 0;
        } else if self.selected >= count {
            self.selected = count - 1;
        }
    }
}

pub fn run(path: &Path) -> Result<()> {
    let mut app = AppState::new(load(path));
    let _guard = TerminalGuard::enter()?;
    let mut terminal = Terminal::new(CrosstermBackend::new(std::io::stdout()))?;
    let result = event_loop(&mut terminal, path, &mut app);
    let _ = terminal.show_cursor();
    result
}

fn event_loop(
    terminal: &mut Terminal<CrosstermBackend<Stdout>>,
    path: &Path,
    app: &mut AppState,
) -> Result<()> {
    loop {
        terminal
            .draw(|frame| draw(frame, app))
            .context("cannot draw terminal UI")?;
        if !event::poll(Duration::from_millis(250))? {
            continue;
        }
        let Event::Key(key) = event::read()? else {
            continue;
        };
        if key.kind != KeyEventKind::Press {
            continue;
        }
        if app.searching {
            match key.code {
                KeyCode::Esc | KeyCode::Enter => app.searching = false,
                KeyCode::Backspace => {
                    app.query.pop();
                    app.clamp_selection();
                }
                KeyCode::Char(c) => {
                    app.query.push(c);
                    app.selected = 0;
                }
                _ => {}
            }
            continue;
        }

        let count = app.visible().len();
        match key.code {
            KeyCode::Char('q') | KeyCode::Esc => return Ok(()),
            KeyCode::Char('r') => {
                app.entries = load(path);
                app.selected = 0;
            }
            KeyCode::Char('f') => {
                app.filter_idx = (app.filter_idx + 1) % FILTERS.len();
                app.selected = 0;
            }
            KeyCode::Char('/') => app.searching = true,
            KeyCode::Char('c') => {
                app.query.clear();
                app.filter_idx = 0;
                app.selected = 0;
            }
            KeyCode::Down | KeyCode::Char('j') if count > 0 => {
                app.selected = app.selected.saturating_add(1).min(count - 1);
            }
            KeyCode::Up | KeyCode::Char('k') => {
                app.selected = app.selected.saturating_sub(1);
            }
            KeyCode::PageDown if count > 0 => {
                app.selected = app.selected.saturating_add(10).min(count - 1);
            }
            KeyCode::PageUp => {
                app.selected = app.selected.saturating_sub(10);
            }
            KeyCode::End | KeyCode::Char('G') if count > 0 => {
                app.selected = count - 1;
            }
            KeyCode::Home | KeyCode::Char('g') => app.selected = 0,
            _ => {}
        }
    }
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

fn draw(frame: &mut Frame, app: &AppState) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Min(6), Constraint::Length(5)])
        .split(frame.area());

    let visible = app.visible();
    let filter_label = app.active_filter().unwrap_or("all");
    let search_label = if app.searching {
        format!(" | search: {}_", app.query)
    } else if !app.query.is_empty() {
        format!(" | search: {}", app.query)
    } else {
        String::new()
    };

    let header = Row::new(vec!["time (UTC)", "action", "rule", "command"])
        .style(Style::default().add_modifier(Modifier::BOLD));
    let rows: Vec<Row> = visible
        .iter()
        .map(|entry| {
            Row::new(vec![
                Cell::from(audit::format_ts(entry.ts)),
                Cell::from(entry.action.clone()).style(action_style(&entry.action)),
                Cell::from(entry.rule.clone()),
                Cell::from(entry.command.clone()),
            ])
        })
        .collect();

    let table = Table::new(
        rows,
        [
            Constraint::Length(20),
            Constraint::Length(7),
            Constraint::Length(22),
            Constraint::Min(20),
        ],
    )
    .header(header)
    .row_highlight_style(Style::default().add_modifier(Modifier::REVERSED))
    .block(Block::default().borders(Borders::ALL).title(format!(
        " agent-gate audit — {}/{} [filter:{filter_label}{search_label}] (j/k, f filter, / search, r reload, q quit) ",
        visible.len(),
        app.entries.len()
    )));

    let mut state = TableState::default();
    if !visible.is_empty() {
        state.select(Some(app.selected.min(visible.len() - 1)));
    }
    frame.render_stateful_widget(table, chunks[0], &mut state);

    let detail_text = visible
        .get(app.selected)
        .map(|e| {
            format!(
                "action: {} (mode={})  rule: {}  reason: {}\ncommand: {}",
                e.action, e.mode, e.rule, e.reason, e.command
            )
        })
        .unwrap_or_else(|| "no matching audit entries".to_string());
    let detail = Paragraph::new(detail_text)
        .wrap(Wrap { trim: false })
        .block(Block::default().borders(Borders::ALL).title(" detail "));
    frame.render_widget(detail, chunks[1]);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn load_reverses_order_and_skips_invalid_lines() {
        let path = std::env::temp_dir().join(format!(
            "agent-gate-tui-{}-{}.jsonl",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::write(
            &path,
            "{\"ts\":1,\"action\":\"allow\",\"rule\":null,\"command\":\"ls\"}\nbroken\n{\"ts\":2,\"action\":\"block\",\"rule\":\"r1\",\"command\":\"rm -rf /\"}\n",
        )
        .unwrap();
        let entries = load(&path);
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].action, "block");
        assert_eq!(entries[1].action, "allow");
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn filter_and_search_narrow_entries() {
        let mut app = AppState::new(vec![
            Entry {
                ts: 2,
                action: "block".to_string(),
                mode: "enforce".to_string(),
                rule: "block-rm".to_string(),
                reason: "destructive".to_string(),
                command: "rm -rf /".to_string(),
            },
            Entry {
                ts: 1,
                action: "allow".to_string(),
                mode: "enforce".to_string(),
                rule: "-".to_string(),
                reason: "-".to_string(),
                command: "ls -la".to_string(),
            },
        ]);
        app.filter_idx = 1; // block
        assert_eq!(app.visible().len(), 1);
        app.filter_idx = 0; // all
        app.query = "ls".to_string();
        assert_eq!(app.visible().len(), 1);
        assert_eq!(app.visible()[0].command, "ls -la");
    }
}
