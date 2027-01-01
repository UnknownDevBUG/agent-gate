//! Data-driven, extensible connector automation (`setup`, `unhook`, `mode`, `status`, `env`).
//!
//! Ships built-in specs for Claude Code, Cursor (`failClosed: true`), Gemini CLI, and
//! Windsurf, loads user-defined `connectors:` from `agent-gate.yaml` (so future agents
//! need zero Rust changes), and integrates universal MCP auto-wrapping (`mcp_wrap`).

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use serde_json::{json, Value};

use crate::config::{Config, CustomConnector, HookStyle};
use crate::connector_hooks::{
    has_hook, has_post_hook, hook_binary_exists, install_hook, remove_hook, sync_hook_command,
    sync_nested_matcher,
};
use crate::{audit, lock, mcp_wrap, packs};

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

fn all_specs(home: &Path, custom: &[CustomConnector]) -> Vec<ConnectorSpec> {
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

fn filter_specs(specs: Vec<ConnectorSpec>, filter: &str) -> Result<Vec<ConnectorSpec>> {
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

/// Inspect every built-in and custom connector for `agent-gate doctor` and `--bom`.
pub fn audit_connectors(config: Option<&Config>) -> Vec<ConnectorAudit> {
    let Some(home) = audit::home_dir() else {
        return Vec::new();
    };
    let custom = config.map(|c| c.connectors.as_slice()).unwrap_or(&[]);
    all_specs(&home, custom)
        .into_iter()
        .map(|spec| {
            let detected = spec.is_detected();
            let parsed = if spec.config_path.exists() {
                read_json_object(&spec.config_path).ok()
            } else {
                None
            };
            let hooked = parsed.as_ref().is_some_and(|root| has_hook(&spec, root));
            let post_hooked = parsed
                .as_ref()
                .is_some_and(|root| has_post_hook(&spec, root));
            let binary_ok = if !hooked {
                true
            } else {
                parsed
                    .as_ref()
                    .map(|root| hook_binary_exists(&spec, root))
                    .unwrap_or(false)
            };
            ConnectorAudit {
                id: spec.id,
                name: spec.display_name,
                detected,
                hooked,
                post_hooked,
                binary_ok,
                config_path: spec.config_path,
            }
        })
        .collect()
}

/// Idempotently repair/upgrade hooks for every detected connector (`agent-gate doctor --fix`).
/// Refuses to mutate OS-locked config files and returns only connectors that needed action.
pub fn repair_connectors(policy_path: &Path, config: Option<&Config>) -> Vec<ConnectorRepair> {
    let Some(home) = audit::home_dir() else {
        return Vec::new();
    };
    let resolved_policy = audit::resolve_path(policy_path);
    let custom = config.map(|c| c.connectors.as_slice()).unwrap_or(&[]);
    let cmd = hook_command(&resolved_policy);
    let mut repairs = Vec::new();

    for spec in all_specs(&home, custom) {
        if !spec.is_detected() {
            continue;
        }
        let mut root = match read_json_object(&spec.config_path) {
            Ok(v) => v,
            Err(err) => {
                repairs.push(ConnectorRepair {
                    name: spec.display_name,
                    config_path: spec.config_path,
                    outcome: RepairOutcome::Failed(format!("cannot parse config: {err:#}")),
                });
                continue;
            }
        };
        let spec_cmd = spec.command_for(&cmd);
        let changes = upgrade_hook(&spec, &mut root, &spec_cmd);
        if changes.is_empty() {
            continue;
        }
        if lock::is_locked(&spec.config_path) {
            repairs.push(ConnectorRepair {
                name: spec.display_name,
                config_path: spec.config_path,
                outcome: RepairOutcome::SkippedLocked,
            });
            continue;
        }
        match backup_and_write_json(&spec.config_path, &root) {
            Ok(()) => repairs.push(ConnectorRepair {
                name: spec.display_name,
                config_path: spec.config_path,
                outcome: RepairOutcome::Fixed(changes.join(", ")),
            }),
            Err(err) => repairs.push(ConnectorRepair {
                name: spec.display_name,
                config_path: spec.config_path,
                outcome: RepairOutcome::Failed(format!("{err:#}")),
            }),
        }
    }
    repairs
}

/// Upgrade an existing or missing connector hook config in place; returns human-readable changes.
fn upgrade_hook(spec: &ConnectorSpec, root: &mut Value, command: &str) -> Vec<String> {
    let mut changes = Vec::new();
    let had_pre = has_hook(spec, root);
    let had_post = has_post_hook(spec, root);
    let bin_was_ok = !had_pre || hook_binary_exists(spec, root);

    if install_hook(spec, root, command) {
        if !had_pre {
            changes.push(format!("installed {} hook", spec.event));
        }
        if spec.post_event.is_some() && !had_post {
            changes.push(format!(
                "installed {} hook",
                spec.post_event.as_deref().unwrap_or("post")
            ));
        }
    }

    if let Some(expected_matcher) = spec.matcher.as_deref() {
        if sync_nested_matcher(spec, root, &spec.event, expected_matcher) {
            changes.push(format!(
                "upgraded {} matcher to '{expected_matcher}'",
                spec.event
            ));
        }
    }
    if let (Some(post_ev), Some(expected_post)) =
        (spec.post_event.as_deref(), spec.post_matcher.as_deref())
    {
        if sync_nested_matcher(spec, root, post_ev, expected_post) {
            changes.push(format!("upgraded {post_ev} matcher to '{expected_post}'"));
        }
    }

    if !bin_was_ok && sync_hook_command(spec, root, &spec.event, command) {
        changes.push("repaired broken agent-gate binary path".to_string());
    }
    changes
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

fn hook_command(policy_path: &Path) -> String {
    let bin = resolve_bin_for_json();
    format!(
        "{} --policy {} hook",
        shell_escape_path(Path::new(&bin)),
        shell_escape_path(policy_path)
    )
}

fn shell_escape_path(path: &Path) -> String {
    let s = path.to_string_lossy();
    if s.chars()
        .any(|c| c.is_whitespace() || c == '\'' || c == '"')
    {
        format!("'{}'", s.replace('\'', "'\\''"))
    } else {
        s.into_owned()
    }
}

/// Auto-setup policy file + hooks across detected AI coding agents (+ optional MCP/shield/lock).
pub fn run_setup(
    policy_path: &Path,
    mode: &str,
    pack: &str,
    agent_filter: &str,
    wrap_mcp: bool,
    all_in_one: bool,
    dry_run: bool,
) -> Result<()> {
    let effective_mcp = wrap_mcp || all_in_one;
    let home = audit::home_dir().context("cannot determine home directory")?;
    let policy_resolved = audit::resolve_path(policy_path);
    let rendered = packs::render(pack, mode)?;

    if !policy_resolved.exists() {
        if dry_run {
            println!(
                "[dry-run] would write starter policy ({pack}, mode={mode}) to {}",
                policy_resolved.display()
            );
        } else {
            if let Some(parent) = policy_resolved.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::write(&policy_resolved, &rendered)
                .with_context(|| format!("cannot write {}", policy_resolved.display()))?;
            println!(
                "policy: created {} (pack={pack}, mode={mode})",
                policy_resolved.display()
            );
        }
    } else {
        println!("policy: keeping existing {}", policy_resolved.display());
    }

    let custom = crate::load_config(&policy_resolved)
        .map(|c| c.connectors)
        .unwrap_or_default();
    let targets = filter_specs(all_specs(&home, &custom), agent_filter)?;
    let cmd = hook_command(&policy_resolved);
    let explicit_single = !agent_filter.eq_ignore_ascii_case("all");
    let mut hooked_any = false;

    for spec in targets {
        if !spec.is_detected() && !explicit_single {
            let first_dir = spec
                .detect_dirs
                .first()
                .map(|p| p.display().to_string())
                .unwrap_or_default();
            println!(
                "  {:<12} skipped (not detected at {first_dir})",
                spec.display_name,
            );
            continue;
        }
        let mut root = read_json_object(&spec.config_path)?;
        let spec_cmd = spec.command_for(&cmd);
        let changed = install_hook(&spec, &mut root, &spec_cmd);
        if !changed {
            println!(
                "  {:<12} already hooked ({})",
                spec.display_name,
                spec.config_path.display()
            );
            hooked_any = true;
            continue;
        }
        if dry_run {
            println!(
                "  {:<12} [dry-run] would update {}",
                spec.display_name,
                spec.config_path.display()
            );
            hooked_any = true;
            continue;
        }
        backup_and_write_json(&spec.config_path, &root)?;
        println!(
            "  {:<12} hooked ({})",
            spec.display_name,
            spec.config_path.display()
        );
        hooked_any = true;
    }

    if effective_mcp {
        println!("\nmcp auto-wrap:");
        mcp_wrap::run(&policy_resolved, None, false, dry_run)?;
    }

    if all_in_one {
        apply_setup_all_extras(&policy_resolved, dry_run)?;
    }

    if !hooked_any && !effective_mcp {
        println!("no supported hook agents detected (~/.claude, ~/.cursor, ~/.gemini, ~/.codex, ~/.codeium/windsurf).");
        println!("tip: use `agent-gate setup --all` for full one-command setup, or `agent-gate wrap -- <agent>`.");
    } else if !dry_run {
        println!(
            "\nnext: test with `agent-gate --policy {} eval \"rm -rf /\"`",
            policy_resolved.display()
        );
        if mode == "observe" {
            println!(
                "      when ready to block, run `agent-gate --policy {} mode enforce`",
                policy_resolved.display()
            );
        }
    }
    Ok(())
}

fn apply_setup_all_extras(policy_resolved: &Path, dry_run: bool) -> Result<()> {
    println!("\nuniversal path shield:");
    if dry_run {
        println!("  [dry-run] would enable PATH shield (`agent-gate shield enable`)");
        println!("  [dry-run] would OS-lock policy and hook configs (`agent-gate lock --all`)");
        return Ok(());
    }
    let _ = crate::shield::run_cli("enable", None)?;
    println!("\nos-level policy lock:");
    let cfg = crate::load_config(policy_resolved).ok();
    lock::run_lock(policy_resolved, cfg.as_ref(), true)?;
    Ok(())
}

/// Remove only `agent-gate` hook entries from agent JSON configs.
pub fn run_unhook(policy_path: &Path, agent_filter: &str, dry_run: bool) -> Result<()> {
    let home = audit::home_dir().context("cannot determine home directory")?;
    let custom = crate::load_config(&audit::resolve_path(policy_path))
        .map(|c| c.connectors)
        .unwrap_or_default();
    let targets = filter_specs(all_specs(&home, &custom), agent_filter)?;

    for spec in targets {
        if !spec.config_path.exists() {
            continue;
        }
        let mut root = read_json_object(&spec.config_path)?;
        if !remove_hook(&spec, &mut root) {
            println!("  {:<12} no agent-gate hook found", spec.display_name);
            continue;
        }
        if dry_run {
            println!(
                "  {:<12} [dry-run] would remove hook from {}",
                spec.display_name,
                spec.config_path.display()
            );
            continue;
        }
        backup_and_write_json(&spec.config_path, &root)?;
        println!(
            "  {:<12} unhooked ({})",
            spec.display_name,
            spec.config_path.display()
        );
    }
    Ok(())
}

/// Switch `mode: observe|enforce` in the policy YAML while preserving comments.
pub fn run_set_mode(policy_path: &Path, new_mode: &str) -> Result<()> {
    let new_mode = match new_mode {
        "observe" | "enforce" => new_mode,
        other => bail!("invalid mode '{other}' (expected 'observe' or 'enforce')"),
    };
    let resolved = audit::resolve_path(policy_path);
    lock::with_human_lock_safe(&resolved, "changing mode", true, || {
        let text = fs::read_to_string(&resolved)
            .with_context(|| format!("cannot read policy file {}", resolved.display()))?;
        let updated = replace_mode_line(&text, new_mode);
        let _: Config = serde_yaml_ng::from_str(&updated).with_context(|| {
            format!(
                "updated policy {} would be invalid YAML",
                resolved.display()
            )
        })?;
        crate::config_allow::atomic_write_policy(&resolved, &updated)?;
        Ok(())
    })?;
    println!("agent-gate: {} -> mode: {new_mode}", resolved.display());
    Ok(())
}

/// Print a POSIX shell snippet so ANY CLI agent can be guarded via `ag <agent>`.
pub fn run_env(policy_path: &Path) {
    let resolved = audit::resolve_path(policy_path);
    let bin = resolve_bin_for_json();
    println!("export AGENT_GATE_POLICY={}", shell_escape_path(&resolved));
    println!(
        "ag() {{ {} --policy \"$AGENT_GATE_POLICY\" wrap -- \"$@\"; }}",
        shell_escape_path(Path::new(&bin))
    );
    println!("# Usage: eval \"$(agent-gate env)\" && ag <any-ai-agent>");
}

fn replace_mode_line(text: &str, new_mode: &str) -> String {
    let mut found = false;
    let mut out: Vec<String> = text
        .lines()
        .map(|line| {
            let trimmed = line.trim_start();
            if !found && trimmed.starts_with("mode:") && !trimmed.starts_with('#') {
                found = true;
                format!("mode: {new_mode}")
            } else {
                line.to_string()
            }
        })
        .collect();
    if !found {
        out.insert(0, format!("mode: {new_mode}"));
    }
    let mut joined = out.join("\n");
    joined.push('\n');
    joined
}

/// Lightweight connector + MCP status summary for the htop-style TUI header.
pub struct LiveConnectorSummary {
    pub connectors: Vec<(String, bool, bool)>, // (display_name, detected, hooked)
    pub mcp_wrapped: usize,
    pub mcp_total: usize,
    pub shield_shims: usize,
}

pub fn live_summary(cfg: Option<&Config>) -> LiveConnectorSummary {
    let mut connectors = Vec::new();
    let mut mcp_wrapped = 0usize;
    let mut mcp_total = 0usize;

    if let Some(home) = audit::home_dir() {
        let cwd = std::env::current_dir().ok();
        let custom = cfg.map(|c| c.connectors.as_slice()).unwrap_or(&[]);
        for spec in all_specs(&home, custom) {
            let detected = spec.is_detected();
            let hooked = detected
                && spec.config_path.exists()
                && read_json_object(&spec.config_path)
                    .map(|root| has_hook(&spec, &root))
                    .unwrap_or(false);
            connectors.push((spec.display_name, detected, hooked));
        }
        for path in mcp_wrap::discover_configs(&home, cwd.as_deref()) {
            if let Some(s) = mcp_wrap::inspect_file(&path) {
                mcp_wrapped += s.wrapped;
                mcp_total += s.total_stdio;
            }
        }
    }

    let (_, shield_shims, _) = crate::shield::status_summary();
    LiveConnectorSummary {
        connectors,
        mcp_wrapped,
        mcp_total,
        shield_shims,
    }
}

/// Print an operational status overview of policy, connectors, MCP configs, channels, and audit.
pub fn run_status(policy_path: &Path) -> Result<()> {
    let home = audit::home_dir();
    let cwd = std::env::current_dir().ok();
    let resolved = audit::resolve_path(policy_path);
    println!("agent-gate status\n");

    let cfg = match crate::load_config(&resolved) {
        Ok(cfg) => {
            println!("policy:       {}", resolved.display());
            println!("mode:         {}", cfg.mode.as_str());
            println!(
                "self_protect: {}",
                if cfg.self_protect { "on" } else { "off" }
            );
            println!(
                "auto_extract: {}",
                if cfg.auto_extract { "on" } else { "off" }
            );
            println!(
                "ast_feature:  {}",
                if cfg!(feature = "ast") { "on" } else { "off" }
            );
            println!("rules:        {}", cfg.rules.len());
            Some(cfg)
        }
        Err(_) => {
            println!(
                "policy:       {} (not found: run `agent-gate setup`)",
                resolved.display()
            );
            println!(
                "ast_feature:  {}",
                if cfg!(feature = "ast") { "on" } else { "off" }
            );
            None
        }
    };

    if let Some(ref cfg) = cfg {
        print_channel_status(cfg);
    }

    println!("\nconnectors:");
    if let Some(ref home) = home {
        let custom = cfg.as_ref().map(|c| c.connectors.as_slice()).unwrap_or(&[]);
        for spec in all_specs(home, custom) {
            let state = if !spec.is_detected() {
                "not installed"
            } else if spec.config_path.exists()
                && read_json_object(&spec.config_path)
                    .map(|root| has_hook(&spec, &root))
                    .unwrap_or(false)
            {
                "hooked"
            } else {
                "detected (not hooked)"
            };
            println!("  {:<12} {state}", spec.display_name);
        }

        let (shield_on, shield_count, shield_path) = crate::shield::status_summary();
        println!(
            "\nuniversal shield: {} ({shield_count} shims, PATH={})",
            if shield_on { "enabled" } else { "disabled" },
            if shield_path { "active" } else { "inactive" }
        );

        let mcp_files = mcp_wrap::discover_configs(home, cwd.as_deref());
        if !mcp_files.is_empty() {
            println!("\nmcp configs (universal discovery):");
            for path in mcp_files {
                if let Some(summary) = mcp_wrap::inspect_file(&path) {
                    println!(
                        "  {} ({}/{} stdio servers wrapped)",
                        summary.path.display(),
                        summary.wrapped,
                        summary.total_stdio
                    );
                }
            }
        }
    }

    let audit_path = audit::resolve_path(
        &cfg.as_ref()
            .map(|c| c.audit.path.clone())
            .unwrap_or_else(|| Config::default().audit.path),
    );
    let entries = crate::tui::load(&audit_path);
    let blocks = entries.iter().filter(|e| e.action == "block").count();
    let asks = entries.iter().filter(|e| e.action == "ask").count();
    let warns = entries.iter().filter(|e| e.action == "warn").count();
    let allows = entries.iter().filter(|e| e.action == "allow").count();
    println!(
        "\naudit:        {} ({} total: {} block, {} ask, {} warn, {} allow)",
        audit_path.display(),
        entries.len(),
        blocks,
        asks,
        warns,
        allows
    );
    if let Some(last_block) = entries.iter().find(|e| e.action == "block") {
        println!(
            "last_block:   {} [{}] {}",
            audit::format_ts(last_block.ts),
            last_block.rule,
            last_block.command
        );
    }
    Ok(())
}

fn print_channel_status(cfg: &Config) {
    let tg_status = match cfg.approval.as_ref().and_then(|a| a.telegram.as_ref()) {
        None => "off".to_string(),
        Some(tg) => {
            let has_token = std::env::var(&tg.token_env)
                .map(|v| !v.trim().is_empty())
                .unwrap_or(false);
            if has_token && !tg.chat_id.trim().is_empty() {
                format!("ready (chat_id={})", tg.chat_id)
            } else {
                format!("configured but missing {} or chat_id", tg.token_env)
            }
        }
    };
    let wh_status = match cfg.alerts.as_ref().and_then(|a| a.webhook.as_ref()) {
        None => "off".to_string(),
        Some(wh) => {
            let has_url = std::env::var(&wh.url_env)
                .map(|v| !v.trim().is_empty())
                .unwrap_or(false);
            if has_url {
                format!("ready (env={})", wh.url_env)
            } else {
                format!("configured but {} is not set", wh.url_env)
            }
        }
    };
    println!("telegram:     {tg_status}");
    println!("webhook:      {wh_status}");
}

fn read_json_object(path: &Path) -> Result<Value> {
    if !path.exists() {
        return Ok(json!({}));
    }
    let text =
        fs::read_to_string(path).with_context(|| format!("cannot read {}", path.display()))?;
    if text.trim().is_empty() {
        return Ok(json!({}));
    }
    let value: Value = serde_json::from_str(&text)
        .with_context(|| format!("invalid JSON in {}", path.display()))?;
    if !value.is_object() {
        bail!("expected JSON object in {}", path.display());
    }
    Ok(value)
}

fn backup_and_write_json(path: &Path, root: &Value) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    if path.exists() {
        let backup = path.with_extension("json.agent-gate.bak");
        let _ = fs::copy(path, backup);
    }
    let formatted = format!("{}\n", serde_json::to_string_pretty(root)?);
    fs::write(path, formatted).with_context(|| format!("cannot write {}", path.display()))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::connector_hooks::first_executable_token;

    #[test]
    fn install_and_remove_hooks_work_for_all_builtin_and_custom_connectors() {
        let home = Path::new("/tmp/fake-home");
        let custom = vec![CustomConnector {
            name: "FutureAgent".to_string(),
            config_path: PathBuf::from("/tmp/fake-home/.future/hooks.json"),
            event: "beforeExec".to_string(),
            style: HookStyle::Flat,
            matcher: None,
        }];
        for spec in all_specs(home, &custom) {
            let mut root = json!({ "customSetting": true });
            let cmd = spec.command_for("agent-gate --policy p.yaml hook");
            assert!(!has_hook(&spec, &root));
            assert!(install_hook(&spec, &mut root, &cmd));
            assert!(has_hook(&spec, &root));
            assert!(hook_binary_exists(&spec, &root));
            if spec.cursor_schema {
                assert_eq!(root["hooks"]["beforeShellExecution"][0]["failClosed"], true);
            }
            if spec.windsurf_schema {
                assert_eq!(root["hooks"]["pre_run_command"][0]["enabled"], true);
            }
            if spec.antigravity_schema {
                assert_eq!(root["agent-gate"]["PreToolUse"][0]["matcher"], "*");
                assert_eq!(root["agent-gate"]["PostToolUse"][0]["matcher"], "*");
            }
            if spec.id == "codex" {
                assert!(root["hooks"]["PreToolUse"][0]["hooks"][0]["command"]
                    .as_str()
                    .unwrap()
                    .starts_with("AGENT_GATE_AGENT=codex "));
            }
            // Idempotent
            assert!(!install_hook(&spec, &mut root, &cmd));
            assert!(remove_hook(&spec, &mut root));
            assert!(!has_hook(&spec, &root));
            assert_eq!(root["customSetting"], true);
        }
    }

    #[test]
    fn replace_mode_line_updates_only_mode_and_keeps_comments() {
        let input = "# comment\nmode: observe\nrules: []\n";
        let out = replace_mode_line(input, "enforce");
        assert!(out.contains("# comment"));
        assert!(out.contains("mode: enforce"));
        assert!(!out.contains("mode: observe"));
    }

    #[test]
    fn first_shell_token_handles_quoted_paths_with_spaces() {
        assert_eq!(
            first_executable_token("'/Users/My Name/.local/bin/agent-gate' --policy p.yaml hook"),
            "/Users/My Name/.local/bin/agent-gate"
        );
        assert_eq!(
            first_executable_token("\"/Users/My Name/bin/agent-gate\" hook"),
            "/Users/My Name/bin/agent-gate"
        );
        assert_eq!(
            first_executable_token("'/Users/O'\\''Brien/agent-gate' hook"),
            "/Users/O'Brien/agent-gate"
        );
        assert_eq!(
            first_executable_token("AGENT_GATE_AGENT=codex agent-gate --policy p.yaml hook"),
            "agent-gate"
        );
        assert_eq!(first_executable_token("agent-gate hook"), "agent-gate");
    }
}
