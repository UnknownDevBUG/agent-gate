//! Built-in connector specifications, custom connector filtering, and hook command builders.

use std::path::{Path, PathBuf};

use anyhow::{bail, Result};

use crate::audit;
use crate::config::{Config, CustomConnector, HookStyle};

/// Single source of truth for agent hook config files protected against tampering
/// by `self_protect` (`policy.rs`) and OS kernel sandbox (`sandbox.rs`).
pub(crate) const PROTECTED_HOOK_REL_FILES: [&str; 8] = [
    ".claude/settings.json",
    ".claude/settings.local.json",
    ".cursor/hooks.json",
    ".gemini/settings.json",
    ".gemini/config/hooks.json",
    ".codex/hooks.json",
    ".codeium/windsurf/hooks.json",
    ".windsurf/hooks.json",
];

pub const DEFAULT_GLOBAL_POLICY: &str = "~/.config/agent-gate.yaml";

#[derive(Debug, Clone)]
pub(crate) struct ConnectorSpec {
    pub id: String,
    pub display_name: String,
    pub detect_dirs: Vec<PathBuf>,
    pub config_path: PathBuf,
    pub event: String,
    pub post_event: Option<String>,
    pub post_matcher: Option<String>,
    pub style: HookStyle,
    pub matcher: Option<String>,
    /// Cursor requires `version: 1` and `failClosed: true`.
    pub cursor_schema: bool,
    /// Windsurf supports `name`, `enabled`, `show_output`.
    pub windsurf_schema: bool,
    /// Antigravity stores named hook blocks at top level (`{"agent-gate":{"PreToolUse":[...]}}`).
    pub antigravity_schema: bool,
    /// Optional `AGENT_GATE_AGENT=<id>` prefix so shared-schema agents appear distinctly in audit/TUI.
    pub agent_env: Option<&'static str>,
}

impl ConnectorSpec {
    pub(crate) fn is_detected(&self) -> bool {
        self.detect_dirs.iter().any(|d| d.exists())
    }

    pub(crate) fn command_for(&self, base_cmd: &str) -> String {
        match self.agent_env {
            Some(name) => format!("AGENT_GATE_AGENT={name} {base_cmd}"),
            None => base_cmd.to_string(),
        }
    }
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct ConnectorAudit {
    pub id: String,
    pub name: String,
    pub detected: bool,
    pub hooked: bool,
    pub post_hooked: bool,
    pub binary_ok: bool,
    pub config_path: PathBuf,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RepairOutcome {
    Fixed(String),
    SkippedLocked,
    Failed(String),
}

#[derive(Debug, Clone)]
pub struct ConnectorRepair {
    pub name: String,
    pub config_path: PathBuf,
    pub outcome: RepairOutcome,
}

fn builtin_specs(home: &Path) -> Vec<ConnectorSpec> {
    vec![
        ConnectorSpec {
            id: "claude".to_string(),
            display_name: "Claude Code".to_string(),
            detect_dirs: vec![home.join(".claude")],
            config_path: home.join(".claude/settings.json"),
            event: "PreToolUse".to_string(),
            post_event: Some("PostToolUse".to_string()),
            post_matcher: Some("Read|WebFetch|Bash".to_string()),
            style: HookStyle::Nested,
            matcher: Some("Bash|Read|Write|Edit|WebFetch".to_string()),
            cursor_schema: false,
            windsurf_schema: false,
            antigravity_schema: false,
            agent_env: None,
        },
        ConnectorSpec {
            id: "cursor".to_string(),
            display_name: "Cursor".to_string(),
            detect_dirs: vec![home.join(".cursor")],
            config_path: home.join(".cursor/hooks.json"),
            event: "beforeShellExecution".to_string(),
            post_event: None,
            post_matcher: None,
            style: HookStyle::Flat,
            matcher: None,
            cursor_schema: true,
            windsurf_schema: false,
            antigravity_schema: false,
            agent_env: None,
        },
        ConnectorSpec {
            id: "gemini".to_string(),
            display_name: "Gemini CLI".to_string(),
            detect_dirs: vec![home.join(".gemini")],
            config_path: home.join(".gemini/settings.json"),
            event: "BeforeTool".to_string(),
            post_event: Some("AfterTool".to_string()),
            post_matcher: Some(".*".to_string()),
            style: HookStyle::Nested,
            matcher: Some(".*".to_string()),
            cursor_schema: false,
            windsurf_schema: false,
            antigravity_schema: false,
            agent_env: None,
        },
        ConnectorSpec {
            id: "antigravity".to_string(),
            display_name: "Antigravity".to_string(),
            detect_dirs: vec![
                home.join(".gemini/antigravity-cli"),
                home.join(".gemini/antigravity"),
                home.join(".gemini/antigravity-ide"),
            ],
            config_path: home.join(".gemini/config/hooks.json"),
            event: "PreToolUse".to_string(),
            post_event: Some("PostToolUse".to_string()),
            post_matcher: Some("*".to_string()),
            style: HookStyle::Nested,
            matcher: Some("*".to_string()),
            cursor_schema: false,
            windsurf_schema: false,
            antigravity_schema: true,
            agent_env: None,
        },
        ConnectorSpec {
            id: "codex".to_string(),
            display_name: "Codex CLI".to_string(),
            detect_dirs: vec![home.join(".codex")],
            config_path: home.join(".codex/hooks.json"),
            event: "PreToolUse".to_string(),
            post_event: Some("PostToolUse".to_string()),
            post_matcher: Some(".*".to_string()),
            style: HookStyle::Nested,
            matcher: Some(".*".to_string()),
            cursor_schema: false,
            windsurf_schema: false,
            antigravity_schema: false,
            agent_env: Some("codex"),
        },
        ConnectorSpec {
            id: "windsurf".to_string(),
            display_name: "Windsurf".to_string(),
            detect_dirs: vec![home.join(".codeium/windsurf")],
            config_path: home.join(".codeium/windsurf/hooks.json"),
            event: "pre_run_command".to_string(),
            post_event: None,
            post_matcher: None,
            style: HookStyle::Flat,
            matcher: None,
            cursor_schema: false,
            windsurf_schema: true,
            antigravity_schema: false,
            agent_env: None,
        },
    ]
}

pub(super) fn all_specs(home: &Path, custom: &[CustomConnector]) -> Vec<ConnectorSpec> {
    let mut specs = builtin_specs(home);
    for c in custom {
        let cfg_path = audit::resolve_path(&c.config_path);
        let detect_dir = cfg_path
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| home.to_path_buf());
        specs.push(ConnectorSpec {
            id: c.name.to_ascii_lowercase(),
            display_name: c.name.clone(),
            detect_dirs: vec![detect_dir],
            config_path: cfg_path,
            event: c.event.clone(),
            post_event: None,
            post_matcher: None,
            style: c.style,
            matcher: c.matcher.clone(),
            cursor_schema: false,
            windsurf_schema: false,
            antigravity_schema: false,
            agent_env: None,
        });
    }
    specs
}

pub(super) fn filter_specs(specs: Vec<ConnectorSpec>, filter: &str) -> Result<Vec<ConnectorSpec>> {
    if filter.eq_ignore_ascii_case("all") {
        return Ok(specs);
    }
    let normalized = match filter.to_ascii_lowercase().as_str() {
        "claudecode" | "claude-code" => "claude".to_string(),
        "gemini-cli" => "gemini".to_string(),
        "agy" | "antigravity-cli" => "antigravity".to_string(),
        "codex-cli" => "codex".to_string(),
        other => other.to_string(),
    };
    let matched: Vec<ConnectorSpec> = specs
        .into_iter()
        .filter(|s| s.id == normalized || s.display_name.eq_ignore_ascii_case(filter))
        .collect();
    if matched.is_empty() {
        bail!(
            "unknown agent '{filter}' (expected all, claude, cursor, gemini, antigravity, codex, windsurf, or a custom connector name)"
        );
    }
    Ok(matched)
}

pub fn default_policy_path() -> PathBuf {
    audit::resolve_path(Path::new(DEFAULT_GLOBAL_POLICY))
}

/// Return existing hook config paths across built-in and custom connectors (used by `lock --all`).
pub fn hook_config_paths(config: Option<&Config>) -> Vec<PathBuf> {
    let Some(home) = audit::home_dir() else {
        return Vec::new();
    };
    let custom = config.map(|c| c.connectors.as_slice()).unwrap_or(&[]);
    all_specs(&home, custom)
        .into_iter()
        .map(|s| s.config_path)
        .filter(|p| p.exists())
        .collect()
}

/// Resolve binary path for JSON `command` fields (no shell quoting needed).
pub fn resolve_bin_for_json() -> String {
    if let Some(path_var) = std::env::var_os("PATH") {
        let exe_name = if cfg!(windows) {
            "agent-gate.exe"
        } else {
            "agent-gate"
        };
        for dir in std::env::split_paths(&path_var) {
            if dir.join(exe_name).is_file() {
                return "agent-gate".to_string();
            }
        }
    }
    std::env::current_exe()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_else(|_| "agent-gate".to_string())
}

pub(super) fn hook_command(policy_path: &Path) -> String {
    let bin = resolve_bin_for_json();
    format!(
        "{} --policy {} hook",
        shell_escape_path(Path::new(&bin)),
        shell_escape_path(policy_path)
    )
}

pub(super) fn shell_escape_path(path: &Path) -> String {
    let s = path.to_string_lossy();
    if s.chars()
        .any(|c| c.is_whitespace() || c == '\'' || c == '"')
    {
        format!("'{}'", s.replace('\'', "'\\''"))
    } else {
        s.into_owned()
    }
}
