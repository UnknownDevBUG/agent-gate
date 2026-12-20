use std::fs;
use std::io::Stdout;
use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result};
use crossterm::event::{self, Event, KeyCode, KeyEventKind};
use crossterm::{execute, terminal};
use ratatui::backend::CrosstermBackend;
use ratatui::layout::Constraint;
use ratatui::style::{Modifier, Style};
use ratatui::widgets::{Block, Borders, Cell, Row, Table, TableState};
use ratatui::{Frame, Terminal};
use serde_json::Value;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub ts: u64,
    pub action: String,
    pub rule: String,
    pub command: String,
}

pub fn load(path: &Path) -> Vec<Entry> {
    let Ok(text) = fs::read_to_string(path) else {
        return Vec::new();
    };
    text.lines()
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
                rule: value
                    .get("rule")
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
        .collect()
}

pub fn run(path: &Path) -> Result<()> {
    let mut entries = load(path);
    terminal::enable_raw_mode()?;
    let mut stdout = std::io::stdout();
    execute!(stdout, terminal::EnterAlternateScreen)?;
    let mut terminal = Terminal::new(CrosstermBackend::new(stdout))?;
    let result = event_loop(&mut terminal, path, &mut entries);
    terminal::disable_raw_mode()?;
    execute!(terminal.backend_mut(), terminal::LeaveAlternateScreen)?;
    terminal.show_cursor()?;
    result
}

fn event_loop(
    terminal: &mut Terminal<CrosstermBackend<Stdout>>,
    path: &Path,
    entries: &mut Vec<Entry>,
) -> Result<()> {
    let mut offset = 0usize;
    loop {
        terminal
            .draw(|frame| draw(frame, entries, offset))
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
        match key.code {
            KeyCode::Char('q') | KeyCode::Esc => return Ok(()),
            KeyCode::Char('r') => {
                *entries = load(path);
                offset = 0;
            }
            KeyCode::Down | KeyCode::Char('j') => {
                offset = offset
                    .saturating_add(1)
                    .min(entries.len().saturating_sub(1));
            }
            KeyCode::Up | KeyCode::Char('k') => offset = offset.saturating_sub(1),
            KeyCode::End => offset = entries.len().saturating_sub(1),
            KeyCode::Home => offset = 0,
            _ => {}
        }
    }
}

fn draw(frame: &mut Frame, entries: &[Entry], offset: usize) {
    let header = Row::new(vec!["time", "action", "rule", "command"])
        .style(Style::default().add_modifier(Modifier::BOLD));
    let rows: Vec<Row> = entries
        .iter()
        .map(|entry| {
            Row::new(vec![
                Cell::from(entry.ts.to_string()),
                Cell::from(entry.action.clone()),
                Cell::from(entry.rule.clone()),
                Cell::from(entry.command.clone()),
            ])
        })
        .collect();
    let table = Table::new(
        rows,
        [
            Constraint::Length(12),
            Constraint::Length(8),
            Constraint::Length(24),
            Constraint::Min(20),
        ],
    )
    .header(header)
    .block(Block::default().borders(Borders::ALL).title(format!(
        " agent-gate audit — {} entries (j/k scroll, r reload, q quit) ",
        entries.len()
    )));
    let mut state = TableState::default().with_offset(offset);
    frame.render_stateful_widget(table, frame.area(), &mut state);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn load_skips_invalid_lines() {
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
            "{\"ts\":1,\"action\":\"block\",\"rule\":\"r1\",\"command\":\"rm -rf /\"}\nbroken\n",
        )
        .unwrap();
        let entries = load(&path);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].action, "block");
        let _ = fs::remove_file(&path);
    }
}
