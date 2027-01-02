//! Live terminal monitor for `agent-gate` (`[1] Guard`, `[2] Tokens & Traffic`, `[3] Settings`, `[4] Report`).

mod guard;
pub mod report;
mod settings;
mod state;
mod tokens;

use std::fs;
use std::io::Stdout;
use std::path::Path;
use std::time::{Duration, Instant, SystemTime};

use anyhow::{Context, Result};
use crossterm::event::{self, Event, KeyCode, KeyEventKind};
use crossterm::{execute, terminal};
use ratatui::backend::CrosstermBackend;
use ratatui::layout::{Constraint, Direction, Layout};
use ratatui::{Frame, Terminal};

use crate::config::Config;
use crate::{audit, connectors, lock, traffic};

pub use guard::agent_style;
pub use state::{load, AppState, Entry, MetaSnapshot, Tab};

const REFRESH_INTERVAL: Duration = Duration::from_millis(500);
const RSS_REFRESH_INTERVAL: Duration = Duration::from_secs(3);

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

pub fn run(
    policy_path: &Path,
    audit_path: &Path,
    loaded_config: Option<Config>,
    initial_tab: &str,
) -> Result<()> {
    let cfg = loaded_config.unwrap_or_default();
    let entries = load(audit_path);
    let audit_ts: Vec<u64> = entries.iter().map(|e| e.ts).collect();
    let traffic_path = audit::resolve_path(&cfg.traffic.path);
    let traffic_records = traffic::load_all(&cfg.traffic, &audit_ts, true);

    let meta = MetaSnapshot {
        mode: cfg.mode.as_str().to_string(),
        self_protect: cfg.self_protect,
        rules_count: cfg.rules.len(),
        connectors: connectors::live_summary(Some(&cfg)),
        rss_kb: crate::proctree::current_rss_kb(),
    };
    let mut app = AppState::new(
        entries,
        traffic_records,
        meta,
        policy_path.to_path_buf(),
        cfg,
        Tab::from_arg(initial_tab),
    );
    app.last_file_sig = file_signature(audit_path);
    app.last_traffic_sig = file_signature(&traffic_path);
    let _guard = TerminalGuard::enter()?;
    let queue = crate::approval_queue::PendingQueue::default_queue();
    let _heartbeat = crate::approval_queue::TuiHeartbeatGuard::start(queue, app.human_auto_relock);
    let mut terminal = Terminal::new(CrosstermBackend::new(std::io::stdout()))?;
    let result = event_loop(&mut terminal, audit_path, &traffic_path, &mut app);
    let _ = terminal.show_cursor();
    result
}

fn file_signature(path: &Path) -> Option<(u64, SystemTime)> {
    let meta = fs::metadata(path).ok()?;
    let mtime = meta.modified().ok()?;
    Some((meta.len(), mtime))
}

fn reload_data(audit_path: &Path, traffic_path: &Path, app: &mut AppState) {
    app.entries = load(audit_path);
    app.last_file_sig = file_signature(audit_path);
    let audit_ts: Vec<u64> = app.entries.iter().map(|e| e.ts).collect();
    app.traffic = traffic::load_all(&app.config.traffic, &audit_ts, true);
    app.last_traffic_sig = file_signature(traffic_path);
    app.policy_locked = lock::is_locked(&app.policy_path);
    app.clamp_selection();
}

fn event_loop(
    terminal: &mut Terminal<CrosstermBackend<Stdout>>,
    audit_path: &Path,
    traffic_path: &Path,
    app: &mut AppState,
) -> Result<()> {
    let queue = crate::approval_queue::PendingQueue::default_queue();
    let mut last_poll = Instant::now();
    let mut last_rss = Instant::now();
    let mut last_hb = Instant::now();
    let mut dirty = true;
    if app.tab == Tab::Report {
        app.report.ensure_loaded(&app.policy_path.clone());
    }

    loop {
        if app.human_auto_relock && last_hb.elapsed() >= Duration::from_millis(500) {
            dirty |= crate::approval_queue::poll_pending_queue(&queue, &mut app.pending);
            last_hb = Instant::now();
        }
        if !app.paused && last_poll.elapsed() >= REFRESH_INTERVAL {
            let a_sig = file_signature(audit_path);
            let t_sig = file_signature(traffic_path);
            if a_sig != app.last_file_sig || t_sig != app.last_traffic_sig {
                reload_data(audit_path, traffic_path, app);
                dirty = true;
            }
            last_poll = Instant::now();
        }
        if last_rss.elapsed() >= RSS_REFRESH_INTERVAL {
            app.meta.rss_kb = crate::proctree::current_rss_kb();
            last_rss = Instant::now();
            dirty = true;
        }
        if dirty {
            terminal
                .draw(|frame| draw(frame, app))
                .context("cannot draw terminal UI")?;
            dirty = false;
        }
        if !event::poll(Duration::from_millis(150))? {
            continue;
        }
        match event::read()? {
            Event::Resize(_, _) => dirty = true,
            Event::Key(key) if key.kind == KeyEventKind::Press => {
                dirty = true;
                if handle_key_event(key.code, audit_path, traffic_path, app) {
                    return Ok(());
                }
            }
            _ => {}
        }
    }
}

/// Returns `true` when the user requested quit (`q` / `Esc`).
fn handle_key_event(
    code: KeyCode,
    audit_path: &Path,
    traffic_path: &Path,
    app: &mut AppState,
) -> bool {
    if handle_modal_or_search_key(code, app) {
        return false;
    }
    match code {
        KeyCode::Char('q') | KeyCode::Esc => return true,
        KeyCode::Char('?') => {
            app.show_about = true;
            return false;
        }
        KeyCode::Char('1') => {
            app.tab = Tab::Guard;
            return false;
        }
        KeyCode::Char('2') => {
            app.tab = Tab::Tokens;
            return false;
        }
        KeyCode::Char('3') => {
            app.tab = Tab::Settings;
            app.policy_locked = lock::is_locked(&app.policy_path);
            return false;
        }
        KeyCode::Char('4') => {
            app.tab = Tab::Report;
            app.report.ensure_loaded(&app.policy_path.clone());
            return false;
        }
        KeyCode::Tab => {
            app.tab = app.tab.next();
            if app.tab == Tab::Report {
                app.report.ensure_loaded(&app.policy_path.clone());
            }
            return false;
        }
        KeyCode::Char('p') => {
            app.paused = !app.paused;
            return false;
        }
        KeyCode::Char('r') => {
            reload_data(audit_path, traffic_path, app);
            if app.tab == Tab::Report {
                app.report.refresh(&app.policy_path.clone());
            }
            app.meta.rss_kb = crate::proctree::current_rss_kb();
            return false;
        }
        _ => {}
    }

    match app.tab {
        Tab::Guard => handle_guard_key(code, app),
        Tab::Tokens => handle_tokens_key(code, app),
        Tab::Settings => handle_settings_key(code, app),
        Tab::Report => report::handle_key(code, app),
    }
    false
}

fn handle_modal_or_search_key(code: KeyCode, app: &mut AppState) -> bool {
    if app.show_about {
        if matches!(
            code,
            KeyCode::Char('?') | KeyCode::Esc | KeyCode::Enter | KeyCode::Char('q')
        ) {
            app.show_about = false;
        }
        return true;
    }
    if app.searching {
        match code {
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
        return true;
    }
    if let Some(decision) = (!app.pending.is_empty())
        .then(|| crate::approval_queue::key_to_decision(code))
        .flatten()
    {
        app.status_msg = crate::approval_queue::resolve_head(&mut app.pending, decision);
        return true;
    }
    false
}

fn handle_guard_key(code: KeyCode, app: &mut AppState) {
    let count = app.visible().len();
    match code {
        KeyCode::Char('f') => {
            app.action_idx = (app.action_idx + 1) % state::ACTION_FILTERS.len();
            app.selected = 0;
        }
        KeyCode::Char('a') => {
            let total_agents = app.known_agents().len();
            app.agent_idx = (app.agent_idx + 1) % (total_agents + 1);
            app.selected = 0;
        }
        KeyCode::Char('A') => app.quick_allow_selected(),
        KeyCode::Char('/') => app.searching = true,
        KeyCode::Char('c') => {
            app.query.clear();
            app.action_idx = 0;
            app.agent_idx = 0;
            app.selected = 0;
        }
        KeyCode::Down | KeyCode::Char('j') if count > 0 => {
            app.selected = app.selected.saturating_add(1).min(count - 1);
        }
        KeyCode::Up | KeyCode::Char('k') => app.selected = app.selected.saturating_sub(1),
        KeyCode::PageDown if count > 0 => {
            app.selected = app.selected.saturating_add(10).min(count - 1);
        }
        KeyCode::PageUp => app.selected = app.selected.saturating_sub(10),
        KeyCode::End | KeyCode::Char('G') if count > 0 => app.selected = count - 1,
        KeyCode::Home | KeyCode::Char('g') => app.selected = 0,
        _ => {}
    }
}

fn handle_tokens_key(code: KeyCode, app: &mut AppState) {
    let agent_count = traffic::summarize_by_agent(&app.windowed_traffic()).len();
    let req_count = app.visible_traffic().len();
    match code {
        KeyCode::Left | KeyCode::Char('h') => app.token_pane_right = false,
        KeyCode::Right | KeyCode::Char('l') | KeyCode::Enter => app.token_pane_right = true,
        KeyCode::Char('w') => {
            app.token_window = app.token_window.next();
            app.token_agent_idx = 0;
            app.token_row_idx = 0;
        }
        KeyCode::Char('b') => {
            app.token_bg_only = !app.token_bg_only;
            app.token_agent_idx = 0;
            app.token_row_idx = 0;
        }
        KeyCode::Down | KeyCode::Char('j') => {
            if app.token_pane_right {
                if req_count > 0 {
                    app.token_row_idx = app.token_row_idx.saturating_add(1).min(req_count - 1);
                }
            } else {
                app.token_agent_idx = app.token_agent_idx.saturating_add(1).min(agent_count);
                app.token_row_idx = 0;
            }
        }
        KeyCode::Up | KeyCode::Char('k') => {
            if app.token_pane_right {
                app.token_row_idx = app.token_row_idx.saturating_sub(1);
            } else {
                app.token_agent_idx = app.token_agent_idx.saturating_sub(1);
                app.token_row_idx = 0;
            }
        }
        _ => {}
    }
}

fn handle_settings_key(code: KeyCode, app: &mut AppState) {
    let max_idx = settings::SETTING_LABELS.len() - 1;
    match code {
        KeyCode::Down | KeyCode::Char('j') => {
            app.settings_idx = app.settings_idx.saturating_add(1).min(max_idx);
        }
        KeyCode::Up | KeyCode::Char('k') => {
            app.settings_idx = app.settings_idx.saturating_sub(1);
        }
        KeyCode::Right | KeyCode::Char('l') | KeyCode::Enter | KeyCode::Char(' ') => {
            app.adjust_setting(true);
        }
        KeyCode::Left | KeyCode::Char('h') => app.adjust_setting(false),
        KeyCode::Char('s') => app.save_settings(),
        _ => {}
    }
}

fn draw(frame: &mut Frame, app: &AppState) {
    let banner_h = if app.pending.is_empty() { 0 } else { 4 };
    let root = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(1),
            Constraint::Length(banner_h),
            Constraint::Min(10),
            Constraint::Length(1),
        ])
        .split(frame.area());

    tokens::draw_tab_bar(frame, root[0], app);
    if !app.pending.is_empty() {
        crate::approval_queue::draw_pending_banner(frame, root[1], &app.pending);
    }
    match app.tab {
        Tab::Guard => guard::draw_guard_tab(frame, root[2], app),
        Tab::Tokens => tokens::draw_tokens_tab(frame, root[2], app),
        Tab::Settings => settings::draw_settings_tab(frame, root[2], app),
        Tab::Report => report::draw_report_tab(frame, root[2], app),
    }
    report::draw_footer(frame, root[3], app);

    if app.show_about {
        settings::draw_about_modal(frame);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Mode;
    use crate::connectors::LiveConnectorSummary;
    use std::path::PathBuf;

    fn test_meta() -> MetaSnapshot {
        MetaSnapshot {
            mode: "enforce".to_string(),
            self_protect: true,
            rules_count: 14,
            connectors: LiveConnectorSummary {
                connectors: Vec::new(),
                mcp_wrapped: 0,
                mcp_total: 0,
                shield_shims: 0,
            },
            rss_kb: Some(4096),
        }
    }

    #[test]
    fn load_reverses_order_and_infers_legacy_agent() {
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
            "{\"ts\":1,\"action\":\"allow\",\"rule\":null,\"command\":\"ls\"}\nbroken\n{\"ts\":2,\"action\":\"block\",\"agent\":\"claude\",\"tool\":\"Bash\",\"latency_ms\":1,\"rule\":\"r1\",\"command\":\"rm -rf /\"}\n",
        )
        .unwrap();
        let entries = load(&path);
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].agent, "claude");
        assert_eq!(entries[0].tool, "Bash");
        assert_eq!(entries[0].latency_ms, Some(1));
        assert_eq!(entries[1].agent, "generic");
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn filter_by_action_agent_and_search_narrows_entries() {
        let mut app = AppState::new(
            vec![
                Entry {
                    ts: 2,
                    action: "block".to_string(),
                    mode: "enforce".to_string(),
                    source: "hook".to_string(),
                    agent: "claude".to_string(),
                    tool: "Bash".to_string(),
                    latency_ms: Some(1),
                    rule: "block-rm".to_string(),
                    reason: "destructive".to_string(),
                    command: "rm -rf /".to_string(),
                },
                Entry {
                    ts: 1,
                    action: "allow".to_string(),
                    mode: "enforce".to_string(),
                    source: "hook".to_string(),
                    agent: "cursor".to_string(),
                    tool: "shell".to_string(),
                    latency_ms: Some(0),
                    rule: "-".to_string(),
                    reason: "-".to_string(),
                    command: "ls -la".to_string(),
                },
            ],
            Vec::new(),
            test_meta(),
            PathBuf::from("nonexistent.yaml"),
            Config::default(),
            Tab::Guard,
        );
        app.action_idx = 1;
        assert_eq!(app.visible().len(), 1);
        app.action_idx = 0;
        app.agent_idx = 2;
        assert_eq!(app.visible().len(), 1);
        assert_eq!(app.visible()[0].agent, "cursor");
        app.agent_idx = 0;
        app.query = "bash".to_string();
        assert_eq!(app.visible().len(), 1);
        assert_eq!(app.visible()[0].agent, "claude");
    }

    #[test]
    fn settings_adjustment_cycles_and_respects_lock() {
        let mut app = AppState::new(
            Vec::new(),
            Vec::new(),
            test_meta(),
            PathBuf::from("nonexistent.yaml"),
            Config::default(),
            Tab::Settings,
        );
        app.settings_idx = 0;
        app.adjust_setting(true);
        assert_eq!(app.config.mode, Mode::Observe);
        assert!(app.settings_dirty);

        app.policy_locked = true;
        app.adjust_setting(true);
        assert_eq!(app.config.mode, Mode::Observe);
    }
}
