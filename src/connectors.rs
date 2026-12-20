//! Zero-touch connector automation for AI coding agents (`setup`, `unhook`, `mode`, `status`).
//!
//! Discovers installed agents (Claude Code, Cursor, Gemini CLI), backs up existing
//! JSON configs before editing, injects idempotent `agent-gate` hook entries, and
//! removes only `agent-gate` entries on `unhook`.

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use serde_json::{json, Map, Value};

use crate::config::Config;
use crate::{audit, packs};

pub const DEFAULT_GLOBAL_POLICY: &str = "~/.config/agent-gate.yaml";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AgentKind {
    Claude,
    Cursor,
    Gemini,
}

impl AgentKind {
    pub fn display_name(self) -> &'static str {
        match self {
            AgentKind::Claude => "Claude Code",
            AgentKind::Cursor => "Cursor",
            AgentKind::Gemini => "Gemini CLI",
        }
    }

    fn detect_dir(self, home: &Path) -> PathBuf {
        match self {
            AgentKind::Claude => home.join(".claude"),
            AgentKind::Cursor => home.join(".cursor"),
            AgentKind::Gemini => home.join(".gemini"),
        }
    }

    fn config_path(self, home: &Path) -> PathBuf {
        match self {
            AgentKind::Claude => home.join(".claude/settings.json"),
            AgentKind::Cursor => home.join(".cursor/hooks.json"),
            AgentKind::Gemini => home.join(".gemini/settings.json"),
        }
    }
}

pub fn parse_agent_filter(filter: &str) -> Result<Vec<AgentKind>> {
    match filter.to_ascii_lowercase().as_str() {
        "all" => Ok(vec![
            AgentKind::Claude,
            AgentKind::Cursor,
            AgentKind::Gemini,
        ]),
        "claude" | "claudecode" | "claude-code" => Ok(vec![AgentKind::Claude]),
        "cursor" => Ok(vec![AgentKind::Cursor]),
        "gemini" | "gemini-cli" => Ok(vec![AgentKind::Gemini]),
        other => bail!("unknown agent '{other}' (expected all, claude, cursor, or gemini)"),
    }
}

pub fn default_policy_path() -> PathBuf {
    audit::resolve_path(Path::new(DEFAULT_GLOBAL_POLICY))
}

fn hook_command(policy_path: &Path) -> String {
    let bin = resolve_bin_name();
    format!("{bin} --policy {} hook", shell_escape_path(policy_path))
}

fn resolve_bin_name() -> String {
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
        .map(|p| shell_escape_path(&p))
        .unwrap_or_else(|_| "agent-gate".to_string())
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

/// Auto-setup policy file + hooks across detected AI coding agents.
pub fn run_setup(
    policy_path: &Path,
    mode: &str,
    pack: &str,
    agent_filter: &str,
    dry_run: bool,
) -> Result<()> {
    let home = audit::home_dir().context("cannot determine home directory")?;
    let targets = parse_agent_filter(agent_filter)?;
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

    let cmd = hook_command(&policy_resolved);
    let explicit_single = !agent_filter.eq_ignore_ascii_case("all");
    let mut hooked_any = false;

    for agent in targets {
        let dir = agent.detect_dir(&home);
        if !dir.exists() && !explicit_single {
            println!(
                "  {:<12} skipped (not detected at {})",
                agent.display_name(),
                dir.display()
            );
            continue;
        }
        let cfg_path = agent.config_path(&home);
        let mut root = read_json_object(&cfg_path)?;
        let changed = install_hook(agent, &mut root, &cmd);
        if !changed {
            println!(
                "  {:<12} already hooked ({})",
                agent.display_name(),
                cfg_path.display()
            );
            hooked_any = true;
            continue;
        }
        if dry_run {
            println!(
                "  {:<12} [dry-run] would update {}",
                agent.display_name(),
                cfg_path.display()
            );
            hooked_any = true;
            continue;
        }
        backup_and_write_json(&cfg_path, &root)?;
        println!(
            "  {:<12} hooked ({})",
            agent.display_name(),
            cfg_path.display()
        );
        hooked_any = true;
    }

    if !hooked_any {
        println!("no supported agents detected (~/.claude, ~/.cursor, ~/.gemini).");
        println!("pass `--agent claude|cursor|gemini` to pre-configure a specific agent.");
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

/// Remove only `agent-gate` hook entries from agent JSON configs.
pub fn run_unhook(agent_filter: &str, dry_run: bool) -> Result<()> {
    let home = audit::home_dir().context("cannot determine home directory")?;
    let targets = parse_agent_filter(agent_filter)?;

    for agent in targets {
        let cfg_path = agent.config_path(&home);
        if !cfg_path.exists() {
            continue;
        }
        let mut root = read_json_object(&cfg_path)?;
        if !remove_hook(agent, &mut root) {
            println!("  {:<12} no agent-gate hook found", agent.display_name());
            continue;
        }
        if dry_run {
            println!(
                "  {:<12} [dry-run] would remove hook from {}",
                agent.display_name(),
                cfg_path.display()
            );
            continue;
        }
        backup_and_write_json(&cfg_path, &root)?;
        println!(
            "  {:<12} unhooked ({})",
            agent.display_name(),
            cfg_path.display()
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
    let text = fs::read_to_string(&resolved)
        .with_context(|| format!("cannot read policy file {}", resolved.display()))?;
    let updated = replace_mode_line(&text, new_mode);
    // Validate the resulting YAML before writing to disk.
    let _: Config = serde_yaml_ng::from_str(&updated).with_context(|| {
        format!(
            "updated policy {} would be invalid YAML",
            resolved.display()
        )
    })?;
    fs::write(&resolved, updated)
        .with_context(|| format!("cannot write policy file {}", resolved.display()))?;
    println!("agent-gate: {} -> mode: {new_mode}", resolved.display());
    Ok(())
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

/// Print an operational status overview of policy, connectors, channels, and audit stats.
pub fn run_status(policy_path: &Path) -> Result<()> {
    let home = audit::home_dir();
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
                "ast_feature:  {}",
                if cfg!(feature = "ast") { "on" } else { "off" }
            );
            println!("rules:        {}", cfg.rules.len());
            Some(cfg)
        }
        Err(_) => {
            println!(
                "policy:       {} (not found — run `agent-gate setup`)",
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

    println!("\nconnectors:");
    if let Some(home) = home {
        for agent in [AgentKind::Claude, AgentKind::Cursor, AgentKind::Gemini] {
            let dir = agent.detect_dir(&home);
            let cfg_path = agent.config_path(&home);
            let state = if !dir.exists() {
                "not installed"
            } else if cfg_path.exists()
                && read_json_object(&cfg_path)
                    .map(|root| has_hook(agent, &root))
                    .unwrap_or(false)
            {
                "hooked"
            } else {
                "detected (not hooked)"
            };
            println!("  {:<12} {state}", agent.display_name());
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

fn is_agent_gate_entry(val: &Value) -> bool {
    val.to_string().contains("agent-gate")
}

fn has_hook(agent: AgentKind, root: &Value) -> bool {
    let key = match agent {
        AgentKind::Claude => "/hooks/PreToolUse",
        AgentKind::Cursor => "/hooks/beforeShellExecution",
        AgentKind::Gemini => "/hooks/BeforeTool",
    };
    root.pointer(key)
        .and_then(Value::as_array)
        .is_some_and(|arr| arr.iter().any(is_agent_gate_entry))
}

fn install_hook(agent: AgentKind, root: &mut Value, command: &str) -> bool {
    if has_hook(agent, root) {
        return false;
    }
    let Some(obj) = root.as_object_mut() else {
        return false;
    };
    if agent == AgentKind::Cursor && !obj.contains_key("version") {
        obj.insert("version".to_string(), json!(1));
    }
    let hooks = obj
        .entry("hooks")
        .or_insert_with(|| Value::Object(Map::new()));
    if !hooks.is_object() {
        *hooks = Value::Object(Map::new());
    }
    let hooks_map = hooks.as_object_mut().expect("hooks is object");

    let (event_key, entry) = match agent {
        AgentKind::Claude => (
            "PreToolUse",
            json!({
                "matcher": "Bash|Write|Edit",
                "hooks": [{ "type": "command", "command": command }]
            }),
        ),
        AgentKind::Cursor => ("beforeShellExecution", json!({ "command": command })),
        AgentKind::Gemini => (
            "BeforeTool",
            json!({
                "matcher": ".*",
                "hooks": [{ "type": "command", "command": command }]
            }),
        ),
    };

    let list = hooks_map
        .entry(event_key)
        .or_insert_with(|| Value::Array(Vec::new()));
    if !list.is_array() {
        *list = Value::Array(Vec::new());
    }
    list.as_array_mut().expect("array").push(entry);
    true
}

fn remove_hook(agent: AgentKind, root: &mut Value) -> bool {
    let event_key = match agent {
        AgentKind::Claude => "PreToolUse",
        AgentKind::Cursor => "beforeShellExecution",
        AgentKind::Gemini => "BeforeTool",
    };
    let Some(arr) = root
        .get_mut("hooks")
        .and_then(Value::as_object_mut)
        .and_then(|h| h.get_mut(event_key))
        .and_then(Value::as_array_mut)
    else {
        return false;
    };
    let before = arr.len();
    arr.retain(|item| !is_agent_gate_entry(item));
    arr.len() != before
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn install_and_remove_hooks_are_idempotent_and_preserve_user_entries() {
        for agent in [AgentKind::Claude, AgentKind::Cursor, AgentKind::Gemini] {
            let mut root = json!({
                "customSetting": true,
                "hooks": {
                    "PreToolUse": [{"matcher": "Other", "hooks": [{"type": "command", "command": "echo ok"}]}],
                    "beforeShellExecution": [{"command": "echo existing"}],
                    "BeforeTool": [{"matcher": "Other", "hooks": [{"type": "command", "command": "echo ok"}]}]
                }
            });
            assert!(!has_hook(agent, &root));
            assert!(install_hook(
                agent,
                &mut root,
                "agent-gate --policy p.yaml hook"
            ));
            assert!(has_hook(agent, &root));
            // Second install must be a no-op.
            assert!(!install_hook(
                agent,
                &mut root,
                "agent-gate --policy p.yaml hook"
            ));
            assert!(remove_hook(agent, &mut root));
            assert!(!has_hook(agent, &root));
            assert_eq!(root["customSetting"], true);
            assert!(root.to_string().contains("echo"));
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
}
