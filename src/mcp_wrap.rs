//! Provider-agnostic MCP config auto-discovery and auto-wrapping (`mcp-wrap`).
//!
//! Finds any JSON config containing `mcpServers` (or VS Code `servers`) across the
//! user's home and current project — covering Claude Code, Claude Desktop, Cursor,
//! Windsurf, Cline, Roo Code, Zed, VS Code, Gemini CLI, Codex, Goose, Continue, and
//! any future MCP client — and wraps stdio servers with `agent-gate mcp-proxy --`.

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde_json::{json, Value};

use crate::audit;

const MAX_CONFIG_BYTES: u64 = 1_048_576;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McpConfigSummary {
    pub path: PathBuf,
    pub total_stdio: usize,
    pub wrapped: usize,
}

/// Discover MCP JSON configuration files across `home` and optional `cwd` without
/// hardcoding a fixed vendor list.
pub fn discover_configs(home: &Path, cwd: Option<&Path>) -> Vec<PathBuf> {
    let mut candidates = Vec::new();

    if let Some(dir) = cwd {
        for rel in [
            ".mcp.json",
            ".cursor/mcp.json",
            ".vscode/mcp.json",
            ".windsurf/mcp_config.json",
            ".gemini/settings.json",
        ] {
            push_if_mcp_file(dir.join(rel), &mut candidates);
        }
    }

    for rel in [
        ".claude.json",
        ".claude/settings.json",
        ".cursor/mcp.json",
        ".codeium/windsurf/mcp_config.json",
        ".gemini/settings.json",
        ".codex/mcp.json",
        ".cline/mcp_settings.json",
        ".continue/mcp.json",
        "Library/Application Support/Claude/claude_desktop_config.json",
    ] {
        push_if_mcp_file(home.join(rel), &mut candidates);
    }

    // Generic discovery: scan `~/.config/<app>/*` and `~/Library/Application Support/<app>/*`
    // for any JSON config containing `mcpServers` (catches unknown/future MCP clients).
    for base in [
        home.join(".config"),
        home.join("Library/Application Support"),
    ] {
        scan_dir_for_mcp(&base, 2, &mut candidates);
    }

    candidates.sort();
    candidates.dedup();
    candidates
}

fn scan_dir_for_mcp(dir: &Path, max_depth: usize, out: &mut Vec<PathBuf>) {
    if max_depth == 0 || !dir.is_dir() {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_symlink() {
            continue;
        }
        let path = entry.path();
        if ft.is_dir() {
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if matches!(
                name.as_ref(),
                "Cache"
                    | "CachedData"
                    | "Code Cache"
                    | "GPUCache"
                    | "logs"
                    | "node_modules"
                    | ".git"
            ) {
                continue;
            }
            scan_dir_for_mcp(&path, max_depth - 1, out);
        } else if ft.is_file() {
            let name = entry.file_name();
            let lower = name.to_string_lossy().to_ascii_lowercase();
            if lower.ends_with(".json")
                && (lower.contains("mcp")
                    || lower == "claude_desktop_config.json"
                    || lower == "settings.json")
            {
                push_if_mcp_file(path, out);
            }
        }
    }
}

fn push_if_mcp_file(path: PathBuf, out: &mut Vec<PathBuf>) {
    if !path.is_file() || out.contains(&path) {
        return;
    }
    if inspect_file(&path).is_some_and(|s| s.total_stdio > 0) {
        out.push(path);
    }
}

pub fn inspect_file(path: &Path) -> Option<McpConfigSummary> {
    let meta = fs::metadata(path).ok()?;
    if meta.len() > MAX_CONFIG_BYTES {
        return None;
    }
    let text = fs::read_to_string(path).ok()?;
    if !text.contains("mcpServers") && !text.contains("\"servers\"") {
        return None;
    }
    let root: Value = serde_json::from_str(&text).ok()?;
    let (total_stdio, wrapped) = count_servers(&root);
    Some(McpConfigSummary {
        path: path.to_path_buf(),
        total_stdio,
        wrapped,
    })
}

fn server_map_mut(root: &mut Value) -> Option<&mut serde_json::Map<String, Value>> {
    let obj = root.as_object_mut()?;
    if obj.get("mcpServers").is_some_and(Value::is_object) {
        return obj.get_mut("mcpServers").and_then(Value::as_object_mut);
    }
    if obj.get("servers").is_some_and(Value::is_object) {
        return obj.get_mut("servers").and_then(Value::as_object_mut);
    }
    None
}

fn server_map(root: &Value) -> Option<&serde_json::Map<String, Value>> {
    let obj = root.as_object()?;
    if let Some(m) = obj.get("mcpServers").and_then(Value::as_object) {
        return Some(m);
    }
    obj.get("servers").and_then(Value::as_object)
}

fn is_wrapped_entry(entry: &Value) -> bool {
    let Some(cmd) = entry.get("command").and_then(Value::as_str) else {
        return false;
    };
    let is_ag = cmd == "agent-gate"
        || cmd.ends_with("/agent-gate")
        || cmd.ends_with("\\agent-gate.exe")
        || cmd == "agent-gate.exe";
    if !is_ag {
        return false;
    }
    entry
        .get("args")
        .and_then(Value::as_array)
        .is_some_and(|args| args.iter().any(|a| a.as_str() == Some("mcp-proxy")))
}

fn count_servers(root: &Value) -> (usize, usize) {
    let Some(map) = server_map(root) else {
        return (0, 0);
    };
    let mut total = 0;
    let mut wrapped = 0;
    for entry in map.values() {
        if entry.get("command").and_then(Value::as_str).is_some() {
            total += 1;
            if is_wrapped_entry(entry) {
                wrapped += 1;
            }
        }
    }
    (total, wrapped)
}

pub fn wrap_json(root: &mut Value, bin: &str, policy_path: &str) -> usize {
    let Some(map) = server_map_mut(root) else {
        return 0;
    };
    let mut changed = 0;
    for entry in map.values_mut() {
        if is_wrapped_entry(entry) {
            continue;
        }
        let Some(orig_cmd) = entry
            .get("command")
            .and_then(Value::as_str)
            .map(str::to_string)
        else {
            continue;
        };
        let orig_args: Vec<Value> = entry
            .get("args")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();

        let mut new_args = vec![
            json!("--policy"),
            json!(policy_path),
            json!("mcp-proxy"),
            json!("--"),
            json!(orig_cmd),
        ];
        new_args.extend(orig_args);

        if let Some(obj) = entry.as_object_mut() {
            obj.insert("command".to_string(), json!(bin));
            obj.insert("args".to_string(), Value::Array(new_args));
            changed += 1;
        }
    }
    changed
}

pub fn unwrap_json(root: &mut Value) -> usize {
    let Some(map) = server_map_mut(root) else {
        return 0;
    };
    let mut changed = 0;
    for entry in map.values_mut() {
        if !is_wrapped_entry(entry) {
            continue;
        }
        let Some(args) = entry.get("args").and_then(Value::as_array).cloned() else {
            continue;
        };
        let Some(sep_idx) = args.iter().position(|a| a.as_str() == Some("--")) else {
            continue;
        };
        let Some(orig_cmd) = args
            .get(sep_idx + 1)
            .and_then(Value::as_str)
            .map(str::to_string)
        else {
            continue;
        };
        let orig_args: Vec<Value> = args.into_iter().skip(sep_idx + 2).collect();
        if let Some(obj) = entry.as_object_mut() {
            obj.insert("command".to_string(), json!(orig_cmd));
            if orig_args.is_empty() {
                obj.remove("args");
            } else {
                obj.insert("args".to_string(), Value::Array(orig_args));
            }
            changed += 1;
        }
    }
    changed
}

/// Wrap all unwrapped stdio MCP servers in a single JSON config file (creates `.agent-gate.bak`).
/// Returns the number of newly wrapped servers (`0` when already wrapped).
pub fn wrap_file(path: &Path, bin: &str, policy_str: &str) -> Result<usize> {
    let text =
        fs::read_to_string(path).with_context(|| format!("cannot read {}", path.display()))?;
    let mut root: Value = serde_json::from_str(&text)
        .with_context(|| format!("invalid JSON in {}", path.display()))?;
    let changed = wrap_json(&mut root, bin, policy_str);
    if changed == 0 {
        return Ok(0);
    }
    let backup = path.with_extension("json.agent-gate.bak");
    let _ = fs::copy(path, backup);
    let formatted = format!("{}\n", serde_json::to_string_pretty(&root)?);
    fs::write(path, formatted).with_context(|| format!("cannot write {}", path.display()))?;
    Ok(changed)
}

/// Auto-wrap or unwrap stdio MCP servers across discovered configs (or a specific `--file`).
pub fn run(policy_path: &Path, file: Option<&Path>, undo: bool, dry_run: bool) -> Result<()> {
    let resolved_policy = audit::resolve_path(policy_path);
    let policy_str = resolved_policy.to_string_lossy().into_owned();
    let bin = crate::connectors::resolve_bin_for_json();

    let targets = match file {
        Some(path) => vec![audit::resolve_path(path)],
        None => {
            let home = audit::home_dir().context("cannot determine home directory")?;
            let cwd = std::env::current_dir().ok();
            discover_configs(&home, cwd.as_deref())
        }
    };

    if targets.is_empty() {
        println!("agent-gate: no MCP config files with stdio servers found");
        return Ok(());
    }

    let mut total_changed = 0usize;
    for path in targets {
        let text =
            fs::read_to_string(&path).with_context(|| format!("cannot read {}", path.display()))?;
        let mut root: Value = serde_json::from_str(&text)
            .with_context(|| format!("invalid JSON in {}", path.display()))?;
        let changed = if undo {
            unwrap_json(&mut root)
        } else {
            wrap_json(&mut root, &bin, &policy_str)
        };
        let verb = if undo { "unwrapped" } else { "wrapped" };
        if changed == 0 {
            println!("  {}: already {verb}", path.display());
            continue;
        }
        total_changed += changed;
        if dry_run {
            println!(
                "  {}: [dry-run] would change {changed} MCP server(s)",
                path.display()
            );
            continue;
        }
        let backup = path.with_extension("json.agent-gate.bak");
        let _ = fs::copy(&path, backup);
        let formatted = format!("{}\n", serde_json::to_string_pretty(&root)?);
        fs::write(&path, formatted).with_context(|| format!("cannot write {}", path.display()))?;
        println!("  {}: {verb} {changed} MCP server(s)", path.display());
    }

    if total_changed > 0 && !dry_run {
        println!("agent-gate: restart your AI editor/client to activate MCP changes");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wrap_and_unwrap_roundtrip_is_idempotent_and_skips_http_servers() {
        let mut root = json!({
            "mcpServers": {
                "fs": { "command": "npx", "args": ["-y", "@mcp/fs", "/tmp"] },
                "remote": { "url": "https://mcp.example.com/sse" }
            }
        });
        assert_eq!(wrap_json(&mut root, "agent-gate", "/etc/ag.yaml"), 1);
        assert_eq!(root["mcpServers"]["fs"]["command"], "agent-gate");
        assert_eq!(
            root["mcpServers"]["fs"]["args"],
            json!([
                "--policy",
                "/etc/ag.yaml",
                "mcp-proxy",
                "--",
                "npx",
                "-y",
                "@mcp/fs",
                "/tmp"
            ])
        );
        // Remote URL server untouched.
        assert_eq!(
            root["mcpServers"]["remote"]["url"],
            "https://mcp.example.com/sse"
        );
        // Second wrap is a no-op.
        assert_eq!(wrap_json(&mut root, "agent-gate", "/etc/ag.yaml"), 0);

        // Unwrap restores original command + args cleanly.
        assert_eq!(unwrap_json(&mut root), 1);
        assert_eq!(root["mcpServers"]["fs"]["command"], "npx");
        assert_eq!(
            root["mcpServers"]["fs"]["args"],
            json!(["-y", "@mcp/fs", "/tmp"])
        );
    }
}
