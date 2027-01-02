//! TUI application state, streaming audit loader, filtering, and settings mutations.

use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use serde_json::Value;

use crate::cli_ops::TokenWindow;
use crate::config::{ApprovalConfig, Config, LocalApprovalMode, Mode};
use crate::connectors::LiveConnectorSummary;
use crate::traffic::TrafficRecord;
use crate::{audit, config, lock, traffic};

use super::report::ReportTabState;

pub(super) const ACTION_FILTERS: [Option<&str>; 5] = [
    None,
    Some("block"),
    Some("ask"),
    Some("warn"),
    Some("allow"),
];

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
    pub(super) fn from_arg(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "tokens" | "traffic" | "2" => Tab::Tokens,
            "settings" | "config" | "3" => Tab::Settings,
            "report" | "reports" | "export" | "4" => Tab::Report,
            _ => Tab::Guard,
        }
    }

    pub(super) fn next(self) -> Self {
        match self {
            Tab::Guard => Tab::Tokens,
            Tab::Tokens => Tab::Settings,
            Tab::Settings => Tab::Report,
            Tab::Report => Tab::Guard,
        }
    }
}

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
    pub report: ReportTabState,
    pub pending: Vec<crate::approval_queue::PendingApproval>,
}

impl AppState {
    pub(super) fn new(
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
            report: ReportTabState::default(),
            pending: Vec::new(),
        }
    }

    pub(super) fn active_action_filter(&self) -> Option<&'static str> {
        ACTION_FILTERS[self.action_idx]
    }

    pub(super) fn known_agents(&self) -> Vec<String> {
        let mut set = BTreeMap::<String, usize>::new();
        for e in &self.entries {
            *set.entry(e.agent.clone()).or_insert(0) += 1;
        }
        set.into_keys().collect()
    }

    pub(super) fn active_agent_filter(&self) -> Option<String> {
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

    pub(super) fn clamp_selection(&mut self) {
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

    pub(super) fn adjust_setting(&mut self, forward: bool) {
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

    pub(super) fn save_settings(&mut self) {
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

    pub(super) fn quick_allow_selected(&mut self) {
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
