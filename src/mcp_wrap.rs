//! Provider-agnostic MCP config auto-discovery and auto-wrapping (`mcp-wrap`).
//!
//! Finds any JSON/JSONC config containing `mcpServers`, VS Code `servers`, or Zed
//! `context_servers`, plus Codex CLI `config.toml` (`[mcp_servers.*]`) across the user's
//! home and current project, and wraps stdio servers with `agent-gate mcp-proxy --`.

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

/// Discover MCP configuration files across `home` and optional `cwd` (JSON, Zed JSONC, Codex TOML).
pub fn discover_configs(home: &Path, cwd: Option<&Path>) -> Vec<PathBuf> {
    let mut candidates = Vec::new();

    if let Some(dir) = cwd {
        for rel in [
            ".mcp.json",
            ".cursor/mcp.json",
            ".vscode/mcp.json",
            ".windsurf/mcp_config.json",
            ".gemini/settings.json",
            ".zed/settings.json",
            ".codex/config.toml",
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
        ".codex/config.toml",
        ".config/zed/settings.json",
        ".cline/mcp_settings.json",
        ".continue/mcp.json",
        "Library/Application Support/Claude/claude_desktop_config.json",
    ] {
        push_if_mcp_file(home.join(rel), &mut candidates);
    }

    // Generic discovery: scan `~/.config/<app>/*` and `~/Library/Application Support/<app>/*`
    // for any JSON/JSONC config containing MCP servers (catches unknown/future MCP clients).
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
            if (lower.ends_with(".json")
                && (lower.contains("mcp")
                    || lower == "claude_desktop_config.json"
                    || lower == "settings.json"))
                || lower == "config.toml"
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

fn is_toml_path(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("toml"))
}

pub fn inspect_file(path: &Path) -> Option<McpConfigSummary> {
    let meta = fs::metadata(path).ok()?;
    if meta.len() > MAX_CONFIG_BYTES {
        return None;
    }
    let text = fs::read_to_string(path).ok()?;
    if is_toml_path(path) {
        if !text.contains("mcp_servers") {
            return None;
        }
        let (total_stdio, wrapped) = inspect_codex_toml(&text);
        return Some(McpConfigSummary {
            path: path.to_path_buf(),
            total_stdio,
            wrapped,
        });
    }
    if !text.contains("mcpServers")
        && !text.contains("\"servers\"")
        && !text.contains("context_servers")
    {
        return None;
    }
    let cleaned = strip_jsonc(&text);
    let root: Value = serde_json::from_str(&cleaned).ok()?;
    let (total_stdio, wrapped) = count_servers(&root);
    Some(McpConfigSummary {
        path: path.to_path_buf(),
        total_stdio,
        wrapped,
    })
}

/// Strip `//` line comments, `/* ... */` block comments, and trailing commas from JSONC (e.g. Zed settings.json).
pub fn strip_jsonc(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut no_comments = String::with_capacity(input.len());
    let mut i = 0usize;
    let mut in_str = false;
    let mut escaped = false;
    while i < bytes.len() {
        let b = bytes[i];
        if in_str {
            no_comments.push(b as char);
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_str = false;
            }
            i += 1;
            continue;
        }
        if b == b'"' {
            in_str = true;
            no_comments.push('"');
            i += 1;
            continue;
        }
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                if bytes[i] == b'\n' {
                    no_comments.push('\n');
                }
                i += 1;
            }
            i = (i + 2).min(bytes.len());
            continue;
        }
        no_comments.push(b as char);
        i += 1;
    }

    // Remove trailing commas before `}` or `]` outside strings.
    let nb = no_comments.as_bytes();
    let mut out = String::with_capacity(nb.len());
    let mut j = 0usize;
    let mut s = false;
    let mut esc = false;
    while j < nb.len() {
        let b = nb[j];
        if s {
            out.push(b as char);
            if esc {
                esc = false;
            } else if b == b'\\' {
                esc = true;
            } else if b == b'"' {
                s = false;
            }
            j += 1;
            continue;
        }
        if b == b'"' {
            s = true;
            out.push('"');
            j += 1;
            continue;
        }
        if b == b',' {
            let mut k = j + 1;
            while k < nb.len() && matches!(nb[k], b' ' | b'\t' | b'\r' | b'\n') {
                k += 1;
            }
            if k < nb.len() && matches!(nb[k], b'}' | b']') {
                j += 1;
                continue;
            }
        }
        out.push(b as char);
        j += 1;
    }
    out
}

fn server_map_mut(root: &mut Value) -> Option<&mut serde_json::Map<String, Value>> {
    let obj = root.as_object_mut()?;
    for key in ["mcpServers", "servers", "context_servers"] {
        if obj.get(key).is_some_and(Value::is_object) {
            return obj.get_mut(key).and_then(Value::as_object_mut);
        }
    }
    None
}

fn server_map(root: &Value) -> Option<&serde_json::Map<String, Value>> {
    let obj = root.as_object()?;
    for key in ["mcpServers", "servers", "context_servers"] {
        if let Some(m) = obj.get(key).and_then(Value::as_object) {
            return Some(m);
        }
    }
    None
}

fn is_agent_gate_bin(cmd: &str) -> bool {
    cmd == "agent-gate"
        || cmd.ends_with("/agent-gate")
        || cmd.ends_with("\\agent-gate.exe")
        || cmd == "agent-gate.exe"
}

fn is_wrapped_entry(entry: &Value) -> bool {
    if let Some(cmd) = entry.get("command").and_then(Value::as_str) {
        return is_agent_gate_bin(cmd)
            && entry
                .get("args")
                .and_then(Value::as_array)
                .is_some_and(|args| args.iter().any(|a| a.as_str() == Some("mcp-proxy")));
    }
    // Zed `context_servers` nested shape: `{ "command": { "path": "...", "args": [...] } }`
    if let Some(cmd_obj) = entry.get("command").and_then(Value::as_object) {
        let Some(path) = cmd_obj.get("path").and_then(Value::as_str) else {
            return false;
        };
        return is_agent_gate_bin(path)
            && cmd_obj
                .get("args")
                .and_then(Value::as_array)
                .is_some_and(|args| args.iter().any(|a| a.as_str() == Some("mcp-proxy")));
    }
    false
}

fn is_stdio_entry(entry: &Value) -> bool {
    entry.get("command").and_then(Value::as_str).is_some()
        || entry
            .get("command")
            .and_then(Value::as_object)
            .and_then(|o| o.get("path"))
            .and_then(Value::as_str)
            .is_some()
}

fn count_servers(root: &Value) -> (usize, usize) {
    let Some(map) = server_map(root) else {
        return (0, 0);
    };
    let mut total = 0;
    let mut wrapped = 0;
    for entry in map.values() {
        if is_stdio_entry(entry) {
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
        // Standard flat shape: `{ "command": "npx", "args": [...] }`
        if let Some(orig_cmd) = entry
            .get("command")
            .and_then(Value::as_str)
            .map(str::to_string)
        {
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
            continue;
        }
        // Zed nested shape: `{ "command": { "path": "npx", "args": [...] } }`
        if let Some(cmd_obj) = entry.get_mut("command").and_then(Value::as_object_mut) {
            let Some(orig_path) = cmd_obj
                .get("path")
                .and_then(Value::as_str)
                .map(str::to_string)
            else {
                continue;
            };
            let orig_args: Vec<Value> = cmd_obj
                .get("args")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            let mut new_args = vec![
                json!("--policy"),
                json!(policy_path),
                json!("mcp-proxy"),
                json!("--"),
                json!(orig_path),
            ];
            new_args.extend(orig_args);
            cmd_obj.insert("path".to_string(), json!(bin));
            cmd_obj.insert("args".to_string(), Value::Array(new_args));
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
        if entry.get("command").and_then(Value::as_str).is_some() {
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
            continue;
        }
        // Zed nested shape
        if let Some(cmd_obj) = entry.get_mut("command").and_then(Value::as_object_mut) {
            let Some(args) = cmd_obj.get("args").and_then(Value::as_array).cloned() else {
                continue;
            };
            let Some(sep_idx) = args.iter().position(|a| a.as_str() == Some("--")) else {
                continue;
            };
            let Some(orig_path) = args
                .get(sep_idx + 1)
                .and_then(Value::as_str)
                .map(str::to_string)
            else {
                continue;
            };
            let orig_args: Vec<Value> = args.into_iter().skip(sep_idx + 2).collect();
            cmd_obj.insert("path".to_string(), json!(orig_path));
            if orig_args.is_empty() {
                cmd_obj.remove("args");
            } else {
                cmd_obj.insert("args".to_string(), Value::Array(orig_args));
            }
            changed += 1;
        }
    }
    changed
}

// --- Codex CLI `config.toml` (`[mcp_servers.<name>]`) pure TOML adapter ---

fn is_codex_mcp_header(line: &str) -> bool {
    let t = line.trim();
    if !t.starts_with('[') || !t.ends_with(']') || t.starts_with("[[") {
        return false;
    }
    let inner = t[1..t.len() - 1].trim();
    // Match `[mcp_servers.foo]` or `[mcp_servers."foo"]` but not nested `[mcp_servers.foo.env]`.
    let Some(rest) = inner.strip_prefix("mcp_servers.") else {
        return false;
    };
    !rest.is_empty() && (!rest.contains('.') || (rest.starts_with('"') && rest.ends_with('"')))
}

fn parse_toml_string_assignment(line: &str, key: &str) -> Option<String> {
    let trimmed = line.trim();
    let (lhs, rhs) = trimmed.split_once('=')?;
    if lhs.trim() != key {
        return None;
    }
    let val = rhs.trim();
    if let Some(s) = val.strip_prefix('"') {
        let end = find_unescaped_quote(s)?;
        let json_str = format!("\"{}\"", &s[..end]);
        return serde_json::from_str::<String>(&json_str).ok();
    }
    if let Some(s) = val.strip_prefix('\'') {
        let end = s.find('\'')?;
        return Some(s[..end].to_string());
    }
    None
}

fn parse_toml_string_array_assignment(line: &str, key: &str) -> Option<Vec<String>> {
    let trimmed = line.trim();
    let (lhs, rhs) = trimmed.split_once('=')?;
    if lhs.trim() != key {
        return None;
    }
    let val = rhs.trim();
    let start = val.find('[')?;
    let end = val.rfind(']')?;
    if end < start {
        return None;
    }
    let array_slice = &val[start..=end];
    serde_json::from_str::<Vec<String>>(array_slice).ok()
}

fn find_unescaped_quote(s: &str) -> Option<usize> {
    let mut escaped = false;
    for (i, ch) in s.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' {
            escaped = true;
            continue;
        }
        if ch == '"' {
            return Some(i);
        }
    }
    None
}

fn format_toml_string(s: &str) -> String {
    serde_json::to_string(s).unwrap_or_else(|_| format!("\"{s}\""))
}

fn format_toml_array(items: &[String]) -> String {
    let parts: Vec<String> = items.iter().map(|s| format_toml_string(s)).collect();
    format!("[{}]", parts.join(", "))
}

/// Inspect Codex `config.toml` and count `(total_stdio, wrapped)` `[mcp_servers.<name>]` sections.
pub fn inspect_codex_toml(text: &str) -> (usize, usize) {
    let mut total = 0usize;
    let mut wrapped = 0usize;
    let mut in_mcp = false;
    let mut cur_cmd: Option<String> = None;
    let mut cur_args: Vec<String> = Vec::new();

    let flush = |cmd: &mut Option<String>,
                 args: &mut Vec<String>,
                 total: &mut usize,
                 wrapped: &mut usize| {
        if let Some(c) = cmd.take() {
            *total += 1;
            if is_agent_gate_bin(&c) && args.iter().any(|a| a == "mcp-proxy") {
                *wrapped += 1;
            }
        }
        args.clear();
    };

    for line in text.lines() {
        let t = line.trim();
        if t.starts_with('[') && t.ends_with(']') {
            flush(&mut cur_cmd, &mut cur_args, &mut total, &mut wrapped);
            in_mcp = is_codex_mcp_header(t);
            continue;
        }
        if !in_mcp || t.is_empty() || t.starts_with('#') {
            continue;
        }
        if let Some(c) = parse_toml_string_assignment(t, "command") {
            cur_cmd = Some(c);
        } else if let Some(a) = parse_toml_string_array_assignment(t, "args") {
            cur_args = a;
        }
    }
    flush(&mut cur_cmd, &mut cur_args, &mut total, &mut wrapped);
    (total, wrapped)
}

/// Wrap or unwrap `[mcp_servers.<name>]` sections in Codex `config.toml`, preserving all other sections/comments.
pub fn transform_codex_toml(
    text: &str,
    bin: &str,
    policy_path: &str,
    undo: bool,
) -> (String, usize) {
    let lines: Vec<&str> = text.lines().collect();
    let mut out: Vec<String> = Vec::with_capacity(lines.len() + 8);
    let mut changed = 0usize;
    let mut i = 0usize;

    while i < lines.len() {
        let line = lines[i];
        if !is_codex_mcp_header(line) {
            out.push(line.to_string());
            i += 1;
            continue;
        }
        // Collect this `[mcp_servers.<name>]` section up to the next `[...]` header.
        let sec_start = i;
        i += 1;
        while i < lines.len() {
            let t = lines[i].trim();
            if t.starts_with('[') && t.ends_with(']') {
                break;
            }
            i += 1;
        }
        let section = &lines[sec_start..i];
        let mut cmd_idx: Option<(usize, String)> = None;
        let mut args_idx: Option<(usize, Vec<String>)> = None;
        for (idx, l) in section.iter().enumerate().skip(1) {
            let t = l.trim();
            if t.is_empty() || t.starts_with('#') {
                continue;
            }
            if let Some(c) = parse_toml_string_assignment(t, "command") {
                cmd_idx = Some((idx, c));
            } else if let Some(a) = parse_toml_string_array_assignment(t, "args") {
                args_idx = Some((idx, a));
            }
        }

        let Some((c_pos, cmd)) = cmd_idx else {
            out.extend(section.iter().map(|s| s.to_string()));
            continue;
        };
        let cur_args = args_idx
            .as_ref()
            .map(|(_, a)| a.clone())
            .unwrap_or_default();
        let already_wrapped = is_agent_gate_bin(&cmd) && cur_args.iter().any(|a| a == "mcp-proxy");

        if !undo && !already_wrapped {
            let mut new_args = vec![
                "--policy".to_string(),
                policy_path.to_string(),
                "mcp-proxy".to_string(),
                "--".to_string(),
                cmd,
            ];
            new_args.extend(cur_args);
            for (idx, l) in section.iter().enumerate() {
                if idx == c_pos {
                    out.push(format!("command = {}", format_toml_string(bin)));
                    if args_idx.is_none() {
                        out.push(format!("args = {}", format_toml_array(&new_args)));
                    }
                } else if args_idx.as_ref().is_some_and(|(a_pos, _)| *a_pos == idx) {
                    out.push(format!("args = {}", format_toml_array(&new_args)));
                } else {
                    out.push(l.to_string());
                }
            }
            changed += 1;
        } else if undo && already_wrapped {
            if let Some(sep_idx) = cur_args.iter().position(|a| a == "--") {
                if let Some(orig_cmd) = cur_args.get(sep_idx + 1).cloned() {
                    let orig_args: Vec<String> = cur_args.into_iter().skip(sep_idx + 2).collect();
                    for (idx, l) in section.iter().enumerate() {
                        if idx == c_pos {
                            out.push(format!("command = {}", format_toml_string(&orig_cmd)));
                        } else if args_idx.as_ref().is_some_and(|(a_pos, _)| *a_pos == idx) {
                            if !orig_args.is_empty() {
                                out.push(format!("args = {}", format_toml_array(&orig_args)));
                            }
                        } else {
                            out.push(l.to_string());
                        }
                    }
                    changed += 1;
                    continue;
                }
            }
            out.extend(section.iter().map(|s| s.to_string()));
        } else {
            out.extend(section.iter().map(|s| s.to_string()));
        }
    }

    let mut rendered = out.join("\n");
    if text.ends_with('\n') || !rendered.is_empty() {
        rendered.push('\n');
    }
    (rendered, changed)
}

fn backup_path_for(path: &Path) -> PathBuf {
    let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("cfg");
    path.with_extension(format!("{ext}.agent-gate.bak"))
}

/// Wrap all unwrapped stdio MCP servers in a single config file (JSON, Zed JSONC, or Codex TOML).
/// Creates `<ext>.agent-gate.bak` before writing and returns the number of newly wrapped servers.
pub fn wrap_file(path: &Path, bin: &str, policy_str: &str) -> Result<usize> {
    let text =
        fs::read_to_string(path).with_context(|| format!("cannot read {}", path.display()))?;
    if is_toml_path(path) {
        let (updated, changed) = transform_codex_toml(&text, bin, policy_str, false);
        if changed == 0 {
            return Ok(0);
        }
        let _ = fs::copy(path, backup_path_for(path));
        fs::write(path, updated).with_context(|| format!("cannot write {}", path.display()))?;
        return Ok(changed);
    }
    let cleaned = strip_jsonc(&text);
    let mut root: Value = serde_json::from_str(&cleaned)
        .with_context(|| format!("invalid JSON in {}", path.display()))?;
    let changed = wrap_json(&mut root, bin, policy_str);
    if changed == 0 {
        return Ok(0);
    }
    let _ = fs::copy(path, backup_path_for(path));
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
        let (rendered, changed) = if is_toml_path(&path) {
            transform_codex_toml(&text, &bin, &policy_str, undo)
        } else {
            let cleaned = strip_jsonc(&text);
            let mut root: Value = serde_json::from_str(&cleaned)
                .with_context(|| format!("invalid JSON in {}", path.display()))?;
            let n = if undo {
                unwrap_json(&mut root)
            } else {
                wrap_json(&mut root, &bin, &policy_str)
            };
            (format!("{}\n", serde_json::to_string_pretty(&root)?), n)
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
        let _ = fs::copy(&path, backup_path_for(&path));
        fs::write(&path, rendered).with_context(|| format!("cannot write {}", path.display()))?;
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
        // Second call is idempotent.
        assert_eq!(wrap_json(&mut root, "agent-gate", "/etc/ag.yaml"), 0);
        assert_eq!(count_servers(&root), (1, 1));
        assert_eq!(root["mcpServers"]["fs"]["command"], "agent-gate");
        assert_eq!(
            root["mcpServers"]["remote"]["url"],
            "https://mcp.example.com/sse"
        );

        assert_eq!(unwrap_json(&mut root), 1);
        assert_eq!(unwrap_json(&mut root), 0);
        assert_eq!(count_servers(&root), (1, 0));
        assert_eq!(root["mcpServers"]["fs"]["command"], "npx");
        assert_eq!(
            root["mcpServers"]["fs"]["args"],
            json!(["-y", "@mcp/fs", "/tmp"])
        );
    }

    #[test]
    fn zed_jsonc_context_servers_wrap_and_unwrap_roundtrip() {
        let jsonc = r#"{
  // Zed editor settings with comments and trailing comma
  "theme": "One Dark",
  /* MCP context servers */
  "context_servers": {
    "filesystem": {
      "command": {
        "path": "npx",
        "args": ["-y", "@modelcontextprotocol/server-filesystem", "/tmp"],
      },
    },
  },
}
"#;
        let cleaned = strip_jsonc(jsonc);
        let mut root: Value = serde_json::from_str(&cleaned).unwrap();
        assert_eq!(count_servers(&root), (1, 0));
        assert_eq!(wrap_json(&mut root, "agent-gate", "/etc/ag.yaml"), 1);
        assert_eq!(wrap_json(&mut root, "agent-gate", "/etc/ag.yaml"), 0);
        assert_eq!(count_servers(&root), (1, 1));
        assert_eq!(
            root["context_servers"]["filesystem"]["command"]["path"],
            "agent-gate"
        );
        assert_eq!(unwrap_json(&mut root), 1);
        assert_eq!(count_servers(&root), (1, 0));
        assert_eq!(
            root["context_servers"]["filesystem"]["command"]["path"],
            "npx"
        );
        assert_eq!(
            root["context_servers"]["filesystem"]["command"]["args"],
            json!(["-y", "@modelcontextprotocol/server-filesystem", "/tmp"])
        );
    }

    #[test]
    fn codex_toml_mcp_servers_wrap_and_unwrap_roundtrip() {
        let toml = r#"# Codex CLI configuration
model = "gpt-5"

[mcp_servers.fs]
command = "npx"
args = ["-y", "@modelcontextprotocol/server-filesystem", "/tmp"]

[mcp_servers.remote]
url = "https://mcp.example.com/sse"
"#;
        assert_eq!(inspect_codex_toml(toml), (1, 0));
        let (wrapped, n1) = transform_codex_toml(toml, "agent-gate", "/etc/ag.yaml", false);
        assert_eq!(n1, 1);
        assert_eq!(inspect_codex_toml(&wrapped), (1, 1));
        assert!(wrapped.contains("# Codex CLI configuration"));
        assert!(wrapped.contains("url = \"https://mcp.example.com/sse\""));
        // Idempotent second wrap
        let (wrapped2, n2) = transform_codex_toml(&wrapped, "agent-gate", "/etc/ag.yaml", false);
        assert_eq!(n2, 0);
        assert_eq!(wrapped2, wrapped);
        // Clean undo restores exact command and args
        let (restored, n3) = transform_codex_toml(&wrapped, "agent-gate", "/etc/ag.yaml", true);
        assert_eq!(n3, 1);
        assert_eq!(inspect_codex_toml(&restored), (1, 0));
        assert!(restored.contains("command = \"npx\""));
        assert!(restored
            .contains("args = [\"-y\", \"@modelcontextprotocol/server-filesystem\", \"/tmp\"]"));
    }
}
