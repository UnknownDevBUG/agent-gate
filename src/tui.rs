//! Live terminal monitor for `agent-gate`.
//!
//! Three views in one lightweight binary:
//! - `[1] Guard`: live hook/MCP/shell decisions, action gauges, per-agent breakdown, shields.
//! - `[2] Tokens & Traffic`: 2-pane agent/app token usage + outbound request feed + `[BG]` idle burn.
//! - `[3] Settings`: live view/edit of runtime & log retention settings (read-only when OS-locked).
//! - `[?] Help & About`: shortcuts and project credits overlay.

use std::collections::BTreeMap;
use std::fs;
use std::io::Stdout;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime};

use anyhow::{Context, Result};
use crossterm::event::{self, Event, KeyCode, KeyEventKind};
use crossterm::{execute, terminal};
use ratatui::backend::CrosstermBackend;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Cell, Paragraph, Row, Table, TableState, Wrap};
use ratatui::{Frame, Terminal};
use serde_json::Value;

use crate::config::{Config, Mode};
use crate::connectors::LiveConnectorSummary;
use crate::traffic::TrafficRecord;
use crate::{audit, config, connectors, lock, traffic, tui_report, tui_views};

const ACTION_FILTERS: [Option<&str>; 5] = [
    None,
    Some("block"),
    Some("ask"),
    Some("warn"),
    Some("allow"),
];
const REFRESH_INTERVAL: Duration = Duration::from_millis(500);
const RSS_REFRESH_INTERVAL: Duration = Duration::from_secs(3);

const DAYS_STEPS: [u32; 6] = [0, 3, 7, 14, 30, 90];
const MB_STEPS: [u32; 6] = [0, 5, 10, 20, 50, 100];
const IDLE_STEPS: [u32; 6] = [0, 2, 5, 10, 15, 30];
const REPEAT_STEPS: [u32; 6] = [0, 3, 5, 10, 20, 50];
const TOKEN_CAP_STEPS: [u64; 6] = [0, 100_000, 500_000, 1_000_000, 5_000_000, 20_000_000];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tab {
    Guard,
    Tokens,
    Settings,
    Report,
}

impl Tab {
    fn from_arg(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "tokens" | "traffic" | "2" => Tab::Tokens,
            "settings" | "config" | "3" => Tab::Settings,
            "report" | "reports" | "export" | "4" => Tab::Report,
            _ => Tab::Guard,
        }
    }

    fn next(self) -> Self {
        match self {
            Tab::Guard => Tab::Tokens,
            Tab::Tokens => Tab::Settings,
            Tab::Settings => Tab::Report,
            Tab::Report => Tab::Guard,
        }
    }
}

pub use crate::cli_ops::TokenWindow;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub ts: u64,
    pub action: String,
    pub mode: String,
    pub source: String,
    pub agent: String,
    pub tool: String,
    pub latency_ms: Option<u64>,
    pub rule: String,
    pub reason: String,
    pub command: String,
}

/// Load audit entries newest-first via streaming `BufReader` (no whole-file String allocation).
pub fn load(path: &Path) -> Vec<Entry> {
    use std::io::{BufRead, BufReader};

    let Ok(file) = fs::File::open(path) else {
        return Vec::new();
    };
    let mut entries: Vec<Entry> = BufReader::new(file)
        .lines()
        .map_while(Result::ok)
        .filter(|line| !line.trim().is_empty())
        .filter_map(|line| {
            let value: Value = serde_json::from_str(&line).ok()?;
            let source = str_field(&value, "source", "hook");
            let agent = value
                .get("agent")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
                .map(str::to_string)
                .unwrap_or_else(|| infer_legacy_agent(&value, &source));
            Some(Entry {
                ts: value.get("ts").and_then(Value::as_u64).unwrap_or(0),
                action: str_field(&value, "action", "?"),
                mode: str_field(&value, "mode", "-"),
                source,
                agent,
                tool: str_field(&value, "tool", "-"),
                latency_ms: value.get("latency_ms").and_then(Value::as_u64),
                rule: str_field(&value, "rule", "-"),
                reason: str_field(&value, "reason", "-"),
                command: str_field(&value, "command", "-"),
            })
        })
        .collect();
    entries.reverse();
    entries
}

fn str_field(value: &Value, key: &str, fallback: &str) -> String {
    value
        .get(key)
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(fallback)
        .to_string()
}

fn infer_legacy_agent(value: &Value, source: &str) -> String {
    let cmd = value.get("command").and_then(Value::as_str).unwrap_or("");
    if cmd.starts_with("mcp:") || source == "mcp" {
        "mcp-proxy".to_string()
    } else if source == "shell" {
        "shell-wrap".to_string()
    } else {
        "generic".to_string()
    }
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

pub struct MetaSnapshot {
    pub mode: String,
    pub self_protect: bool,
    pub rules_count: usize,
    pub connectors: LiveConnectorSummary,
    pub rss_kb: Option<u64>,
}

pub struct AppState {
    pub tab: Tab,
    pub show_about: bool,
    pub entries: Vec<Entry>,
    pub action_idx: usize,
    pub agent_idx: usize,
    pub query: String,
    pub searching: bool,
    pub paused: bool,
    pub selected: usize,
    pub last_file_sig: Option<(u64, SystemTime)>,
    pub last_traffic_sig: Option<(u64, SystemTime)>,
    pub meta: MetaSnapshot,
    pub traffic: Vec<TrafficRecord>,
    pub token_agent_idx: usize,
    pub token_row_idx: usize,
    pub token_pane_right: bool,
    pub token_window: TokenWindow,
    pub token_bg_only: bool,
    pub policy_path: PathBuf,
    pub config: Config,
    pub policy_locked: bool,
    pub human_auto_relock: bool,
    pub settings_idx: usize,
    pub settings_dirty: bool,
    pub status_msg: Option<String>,
    pub report: tui_report::ReportTabState,
    pub pending: Vec<crate::approval_queue::PendingApproval>,
}

impl AppState {
    fn new(
        entries: Vec<Entry>,
        traffic_records: Vec<TrafficRecord>,
        meta: MetaSnapshot,
        policy_path: PathBuf,
        cfg: Config,
        initial_tab: Tab,
    ) -> Self {
        let policy_locked = lock::is_locked(&policy_path);
        let human_auto_relock = lock::is_verified_human_tty();
        Self {
            tab: initial_tab,
            show_about: false,
            entries,
            action_idx: 0,
            agent_idx: 0,
            query: String::new(),
            searching: false,
            paused: false,
            selected: 0,
            last_file_sig: None,
            last_traffic_sig: None,
            meta,
            traffic: traffic_records,
            token_agent_idx: 0,
            token_row_idx: 0,
            token_pane_right: false,
            token_window: TokenWindow::All,
            token_bg_only: false,
            policy_path,
            config: cfg,
            policy_locked,
            human_auto_relock,
            settings_idx: 0,
            settings_dirty: false,
            status_msg: None,
            report: tui_report::ReportTabState::default(),
            pending: Vec::new(),
        }
    }

    fn active_action_filter(&self) -> Option<&'static str> {
        ACTION_FILTERS[self.action_idx]
    }

    fn known_agents(&self) -> Vec<String> {
        let mut set = BTreeMap::<String, usize>::new();
        for e in &self.entries {
            *set.entry(e.agent.clone()).or_insert(0) += 1;
        }
        set.into_keys().collect()
    }

    fn active_agent_filter(&self) -> Option<String> {
        if self.agent_idx == 0 {
            return None;
        }
        self.known_agents().get(self.agent_idx - 1).cloned()
    }

    pub fn visible(&self) -> Vec<&Entry> {
        let action_filter = self.active_action_filter();
        let agent_filter = self.active_agent_filter();
        let q = self.query.to_ascii_lowercase();
        self.entries
            .iter()
            .filter(|e| action_filter.is_none_or(|want| e.action.eq_ignore_ascii_case(want)))
            .filter(|e| {
                agent_filter
                    .as_deref()
                    .is_none_or(|want| e.agent.eq_ignore_ascii_case(want))
            })
            .filter(|e| {
                q.is_empty()
                    || e.command.to_ascii_lowercase().contains(&q)
                    || e.rule.to_ascii_lowercase().contains(&q)
                    || e.agent.to_ascii_lowercase().contains(&q)
                    || e.tool.to_ascii_lowercase().contains(&q)
                    || e.reason.to_ascii_lowercase().contains(&q)
            })
            .collect()
    }

    pub fn windowed_traffic(&self) -> Vec<TrafficRecord> {
        let cutoff = self.token_window.cutoff(audit::now_unix());
        self.traffic
            .iter()
            .filter(|r| cutoff.is_none_or(|c| r.ts >= c))
            .filter(|r| !self.token_bg_only || r.background)
            .cloned()
            .collect()
    }

    pub fn visible_traffic(&self) -> Vec<&TrafficRecord> {
        let cutoff = self.token_window.cutoff(audit::now_unix());
        let selected_agent = if self.token_agent_idx == 0 {
            None
        } else {
            let scoped = self.windowed_traffic();
            traffic::summarize_by_agent(&scoped)
                .get(self.token_agent_idx - 1)
                .map(|s| s.agent.clone())
        };
        self.traffic
            .iter()
            .filter(|r| cutoff.is_none_or(|c| r.ts >= c))
            .filter(|r| !self.token_bg_only || r.background)
            .filter(|r| {
                selected_agent
                    .as_deref()
                    .is_none_or(|a| r.agent.eq_ignore_ascii_case(a))
            })
            .collect()
    }

    fn clamp_selection(&mut self) {
        let count = self.visible().len();
        self.selected = if count == 0 {
            0
        } else {
            self.selected.min(count - 1)
        };
        let t_count = self.visible_traffic().len();
        self.token_row_idx = if t_count == 0 {
            0
        } else {
            self.token_row_idx.min(t_count - 1)
        };
    }

    fn adjust_setting(&mut self, forward: bool) {
        if self.policy_locked && !self.human_auto_relock {
            self.status_msg =
                Some("Policy is OS-locked. Run `agent-gate unlock` to edit.".to_string());
            return;
        }
        match self.settings_idx {
            0 => {
                self.config.mode = if self.config.mode == Mode::Enforce {
                    Mode::Observe
                } else {
                    Mode::Enforce
                };
            }
            1 => {
                use crate::security::AutonomyLevel as L;
                let levels = [L::L0, L::L1, L::L2, L::L3];
                let pos = levels
                    .iter()
                    .position(|&l| l == self.config.autonomy)
                    .unwrap_or(2);
                let next = if forward {
                    (pos + 1) % levels.len()
                } else {
                    (pos + levels.len() - 1) % levels.len()
                };
                self.config.autonomy = levels[next];
            }
            2 => {
                use crate::config::{ApprovalConfig, LocalApprovalMode};
                let ap = self
                    .config
                    .approval
                    .get_or_insert_with(ApprovalConfig::default);
                ap.local = if ap.local == LocalApprovalMode::Auto {
                    LocalApprovalMode::Off
                } else {
                    LocalApprovalMode::Auto
                };
            }
            3 => self.config.self_protect = !self.config.self_protect,
            4 => self.config.workspace_only = !self.config.workspace_only,
            5 => {
                self.config.circuit_breaker.max_repeats = cycle_step(
                    self.config.circuit_breaker.max_repeats,
                    &REPEAT_STEPS,
                    forward,
                );
            }
            6 => {
                self.config.audit.max_days =
                    cycle_step(self.config.audit.max_days, &DAYS_STEPS, forward);
            }
            7 => {
                self.config.audit.max_mb = cycle_step(self.config.audit.max_mb, &MB_STEPS, forward);
            }
            8 => {
                self.config.traffic.max_days =
                    cycle_step(self.config.traffic.max_days, &DAYS_STEPS, forward);
            }
            9 => {
                self.config.traffic.max_mb =
                    cycle_step(self.config.traffic.max_mb, &MB_STEPS, forward);
            }
            10 => {
                self.config.traffic.idle_mins =
                    cycle_step(self.config.traffic.idle_mins, &IDLE_STEPS, forward);
            }
            11 => {
                self.config.traffic.hourly_token_limit = cycle_step(
                    self.config.traffic.hourly_token_limit,
                    &TOKEN_CAP_STEPS,
                    forward,
                );
            }
            12 => {
                self.config.traffic.daily_token_limit = cycle_step(
                    self.config.traffic.daily_token_limit,
                    &TOKEN_CAP_STEPS,
                    forward,
                );
            }
            _ => return,
        }
        self.settings_dirty = true;
        self.status_msg = Some(if self.policy_locked {
            "Modified: press `s` to auto-unlock, save, and re-lock.".to_string()
        } else {
            "Modified: press `s` to save to agent-gate.yaml.".to_string()
        });
    }

    fn save_settings(&mut self) {
        self.policy_locked = lock::is_locked(&self.policy_path);
        let was_locked = self.policy_locked;
        let path = self.policy_path.clone();
        let cfg = self.config.clone();
        match lock::with_human_lock_safe(&path, "saving settings", false, || {
            config::save_runtime_settings(&path, &cfg)
        }) {
            Ok(()) => {
                self.policy_locked = lock::is_locked(&self.policy_path);
                self.settings_dirty = false;
                self.meta.mode = self.config.mode.as_str().to_string();
                self.meta.self_protect = self.config.self_protect;
                self.status_msg = Some(if was_locked {
                    format!("Saved & re-locked {}", self.policy_path.display())
                } else {
                    format!("Saved settings to {}", self.policy_path.display())
                });
            }
            Err(err) => {
                self.status_msg = Some(format!("Save failed: {err:#}"));
            }
        }
    }

    fn quick_allow_selected(&mut self) {
        self.policy_locked = lock::is_locked(&self.policy_path);
        let was_locked = self.policy_locked;
        let Some(entry) = self.visible().get(self.selected).copied().cloned() else {
            self.status_msg = Some("No event selected for Quick-Allow.".to_string());
            return;
        };
        let cmd = entry.command.trim();
        if cmd.is_empty() || cmd == "-" {
            self.status_msg = Some("Selected event has no command to allow.".to_string());
            return;
        }
        let tool = (entry.tool != "-" && !entry.tool.trim().is_empty()).then_some(entry.tool);
        let spec = config::AllowRuleSpec {
            name: None,
            tool,
            pattern: config::exact_command_pattern(cmd),
            reason: Some("added via TUI quick-allow".to_string()),
        };
        match crate::config_allow::prepend_allow_rule_with_confirm(&self.policy_path, &spec, false)
        {
            Ok(rule_name) => {
                self.policy_locked = lock::is_locked(&self.policy_path);
                self.meta.rules_count += 1;
                self.status_msg = Some(if was_locked {
                    format!(
                        "Quick-Allow added '{rule_name}' & re-locked {}",
                        self.policy_path.display()
                    )
                } else {
                    format!(
                        "Quick-Allow added '{rule_name}' to {}",
                        self.policy_path.display()
                    )
                });
            }
            Err(err) => {
                self.status_msg = Some(format!("Quick-Allow failed: {err:#}"));
            }
        }
    }
}

fn cycle_step<T: Copy + PartialOrd>(current: T, steps: &[T], forward: bool) -> T {
    let pos = steps
        .iter()
        .position(|&v| v == current)
        .unwrap_or_else(|| steps.iter().position(|&v| v > current).unwrap_or(0));
    let next = if forward {
        (pos + 1) % steps.len()
    } else if pos == 0 {
        steps.len() - 1
    } else {
        pos - 1
    };
    steps[next]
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
        rss_kb: current_rss_kb(),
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

/// Read current process RSS in KiB without spawning subprocesses (`ps`).
fn current_rss_kb() -> Option<u64> {
    crate::proctree::current_rss_kb()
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
            app.meta.rss_kb = current_rss_kb();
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
            Event::Resize(_, _) => {
                dirty = true;
                continue;
            }
            Event::Key(key) if key.kind == KeyEventKind::Press => {
                dirty = true;
                if handle_modal_or_search_key(key.code, app) {
                    continue;
                }

                // Global shortcuts across all tabs
                match key.code {
                    KeyCode::Char('q') | KeyCode::Esc => return Ok(()),
                    KeyCode::Char('?') => {
                        app.show_about = true;
                        continue;
                    }
                    KeyCode::Char('1') => {
                        app.tab = Tab::Guard;
                        continue;
                    }
                    KeyCode::Char('2') => {
                        app.tab = Tab::Tokens;
                        continue;
                    }
                    KeyCode::Char('3') => {
                        app.tab = Tab::Settings;
                        app.policy_locked = lock::is_locked(&app.policy_path);
                        continue;
                    }
                    KeyCode::Char('4') => {
                        app.tab = Tab::Report;
                        app.report.ensure_loaded(&app.policy_path.clone());
                        continue;
                    }
                    KeyCode::Tab => {
                        app.tab = app.tab.next();
                        if app.tab == Tab::Report {
                            app.report.ensure_loaded(&app.policy_path.clone());
                        }
                        continue;
                    }
                    KeyCode::Char('p') => {
                        app.paused = !app.paused;
                        continue;
                    }
                    KeyCode::Char('r') => {
                        reload_data(audit_path, traffic_path, app);
                        if app.tab == Tab::Report {
                            app.report.refresh(&app.policy_path.clone());
                        }
                        app.meta.rss_kb = current_rss_kb();
                        continue;
                    }
                    _ => {}
                }

                match app.tab {
                    Tab::Guard => handle_guard_key(key.code, app),
                    Tab::Tokens => handle_tokens_key(key.code, app),
                    Tab::Settings => handle_settings_key(key.code, app),
                    Tab::Report => tui_report::handle_key(key.code, app),
                }
            }
            _ => {}
        }
    }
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
            app.action_idx = (app.action_idx + 1) % ACTION_FILTERS.len();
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
    let max_idx = tui_views::SETTING_LABELS.len() - 1;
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
        "antigravity" => Style::default()
            .fg(Color::LightCyan)
            .add_modifier(Modifier::BOLD),
        "codex" => Style::default()
            .fg(Color::LightYellow)
            .add_modifier(Modifier::BOLD),
        "windsurf" => Style::default()
            .fg(Color::LightCyan)
            .add_modifier(Modifier::BOLD),
        "deepseek" | "ollama" | "qwen" | "llama" => Style::default()
            .fg(Color::LightMagenta)
            .add_modifier(Modifier::BOLD),
        "mcp-proxy" => Style::default().fg(Color::LightGreen),
        "shell-wrap" => Style::default().fg(Color::Yellow),
        _ => Style::default().fg(Color::Gray),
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

fn draw(frame: &mut Frame, app: &AppState) {
    let banner_h = if app.pending.is_empty() { 0 } else { 4 };
    let root = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(1),        // tab bar
            Constraint::Length(banner_h), // live pending ASK approval banner
            Constraint::Min(10),          // active tab body
            Constraint::Length(1),        // keybinding footer
        ])
        .split(frame.area());

    tui_views::draw_tab_bar(frame, root[0], app);
    if !app.pending.is_empty() {
        crate::approval_queue::draw_pending_banner(frame, root[1], &app.pending);
    }
    match app.tab {
        Tab::Guard => draw_guard_tab(frame, root[2], app),
        Tab::Tokens => tui_views::draw_tokens_tab(frame, root[2], app),
        Tab::Settings => tui_views::draw_settings_tab(frame, root[2], app),
        Tab::Report => tui_report::draw_report_tab(frame, root[2], app),
    }
    tui_report::draw_footer(frame, root[3], app);

    if app.show_about {
        tui_views::draw_about_modal(frame);
    }
}

fn draw_guard_tab(frame: &mut Frame, area: Rect, app: &AppState) {
    let layout = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(7), // telemetry header
            Constraint::Min(8),    // live event table
            Constraint::Length(5), // selected entry detail
        ])
        .split(area);

    draw_header(frame, layout[0], app);
    draw_table(frame, layout[1], app);
    draw_detail(frame, layout[2], app);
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

#[cfg(test)]
mod tests {
    use super::*;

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
        app.action_idx = 1; // block
        assert_eq!(app.visible().len(), 1);
        app.action_idx = 0; // all
        app.agent_idx = 2; // cursor (BTreeMap order: claude=1, cursor=2)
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
        app.settings_idx = 0; // mode
        app.adjust_setting(true);
        assert_eq!(app.config.mode, Mode::Observe);
        assert!(app.settings_dirty);

        app.policy_locked = true;
        app.adjust_setting(true);
        // Must remain unchanged when OS-locked.
        assert_eq!(app.config.mode, Mode::Observe);
    }
}
