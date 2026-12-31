//! Provider-agnostic MCP config auto-discovery and auto-wrapping (`mcp-wrap`).
//!
//! Finds MCP configurations in JSON, Zed JSONC (`context_servers`), and Codex TOML
//! (`[mcp_servers.*]`) across the user's home and current project — covering Claude Code,
//! Claude Desktop, Cursor, Windsurf, Cline, Roo Code, Zed, VS Code, Gemini CLI, Codex,
//! Goose, Continue, and any future MCP client — and wraps stdio servers in place while
//! preserving comments and formatting.

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use jsonc_parser::cst::{CstObject, CstRootNode};

use crate::audit;

const MAX_CONFIG_BYTES: u64 = 1_048_576;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McpConfigSummary {
    pub path: PathBuf,
    pub total_stdio: usize,
    pub wrapped: usize,
}

/// Discover MCP configuration file paths across `home` and optional `cwd`.
pub fn discover_configs(home: &Path, cwd: Option<&Path>) -> Vec<PathBuf> {
    discover_summaries(home, cwd)
        .into_iter()
        .map(|s| s.path)
        .collect()
}

/// Discover MCP configurations and return parsed summaries in a single pass (avoids double-parsing).
pub fn discover_summaries(home: &Path, cwd: Option<&Path>) -> Vec<McpConfigSummary> {
    let mut candidates = Vec::new();
    let mut seen = HashSet::new();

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
            push_if_mcp_file(dir.join(rel), &mut seen, &mut candidates);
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
        push_if_mcp_file(home.join(rel), &mut seen, &mut candidates);
    }

    // Generic discovery: scan `~/.config/<app>/*` and `~/Library/Application Support/<app>/*`
    // for any JSON/JSONC/TOML config containing MCP servers (catches unknown/future MCP clients).
    for base in [
        home.join(".config"),
        home.join("Library/Application Support"),
    ] {
        scan_dir_for_mcp(&base, 2, &mut seen, &mut candidates);
    }

    candidates.sort_by(|a, b| a.path.cmp(&b.path));
    candidates
}

fn scan_dir_for_mcp(
    dir: &Path,
    max_depth: usize,
    seen: &mut HashSet<PathBuf>,
    out: &mut Vec<McpConfigSummary>,
) {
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
            scan_dir_for_mcp(&path, max_depth - 1, seen, out);
        } else if ft.is_file() {
            let name = entry.file_name();
            let lower = name.to_string_lossy().to_ascii_lowercase();
            if (lower.ends_with(".json")
                && (lower.contains("mcp")
                    || lower == "claude_desktop_config.json"
                    || lower == "settings.json"))
                || lower == "config.toml"
            {
                push_if_mcp_file(path, seen, out);
            }
        }
    }
}

fn push_if_mcp_file(path: PathBuf, seen: &mut HashSet<PathBuf>, out: &mut Vec<McpConfigSummary>) {
    if !path.is_file() {
        return;
    }
    let canonical = fs::canonicalize(&path).unwrap_or_else(|_| path.clone());
    if !seen.insert(canonical) {
        return;
    }
    if let Some(summary) = inspect_file(&path).filter(|s| s.total_stdio > 0) {
        out.push(summary);
    }
}

pub fn inspect_file(path: &Path) -> Option<McpConfigSummary> {
    let meta = fs::metadata(path).ok()?;
    if meta.len() > MAX_CONFIG_BYTES {
        return None;
    }
    let text = fs::read_to_string(path).ok()?;
    if ![
        "mcpServers",
        "\"servers\"",
        "context_servers",
        "mcp_servers",
    ]
    .iter()
    .any(|key| text.contains(key))
    {
        return None;
    }
    let (counts, _) = process(path, &text, Action::Inspect).ok()?;
    Some(McpConfigSummary {
        path: path.to_path_buf(),
        total_stdio: counts.total,
        wrapped: counts.wrapped,
    })
}

#[derive(Clone, Copy)]
enum Action<'a> {
    Inspect,
    Wrap { bin: &'a str, policy: &'a str },
    Undo,
}

#[derive(Default)]
struct Counts {
    total: usize,
    wrapped: usize,
    changed: usize,
}

// Only edit the proxy prefix. Keep user arguments (including their comments)
// in the original syntax tree.
struct Edit {
    command: String,
    prepend: Vec<String>,
    remove: usize,
}

impl Counts {
    fn visit(&mut self, action: Action, command: &str, args: &[String]) -> Option<Edit> {
        self.total += 1;
        let wrapped = matches!(
            command.rsplit(['/', '\\']).next(),
            Some("agent-gate" | "agent-gate.exe")
        ) && args.iter().any(|arg| arg == "mcp-proxy");
        self.wrapped += usize::from(wrapped);
        let edit = match action {
            Action::Wrap { bin, policy } if !wrapped => Edit {
                command: bin.into(),
                prepend: ["--policy", policy, "mcp-proxy", "--", command]
                    .map(String::from)
                    .into(),
                remove: 0,
            },
            Action::Undo if wrapped => {
                let index = args
                    .windows(2)
                    .position(|pair| pair == ["mcp-proxy", "--"])?
                    + 2;
                Edit {
                    command: args.get(index)?.clone(),
                    prepend: vec![],
                    remove: index + 1,
                }
            }
            _ => return None,
        };
        self.changed += 1;
        Some(edit)
    }
}

fn process(path: &Path, text: &str, action: Action) -> Result<(Counts, String)> {
    let mut counts = Counts::default();
    if path.extension().is_some_and(|ext| ext == "toml") {
        let mut doc = text
            .parse::<toml_edit::DocumentMut>()
            .map_err(|_| anyhow::anyhow!("invalid TOML in {}", path.display()))?;
        if let Some(servers) = doc
            .get_mut("mcp_servers")
            .and_then(toml_edit::Item::as_table_like_mut)
        {
            for (_, server) in servers.iter_mut() {
                if let Some(table) = server.as_table_like_mut() {
                    edit_toml(table, action, &mut counts);
                }
            }
        }
        let output = if counts.changed == 0 {
            String::new()
        } else {
            doc.to_string()
        };
        return Ok((counts, output));
    }

    let options = jsonc_parser::ParseOptions {
        allow_loose_object_property_names: false,
        ..Default::default()
    };
    let doc = CstRootNode::parse(text, &options)
        .map_err(|_| anyhow::anyhow!("invalid JSON in {}", path.display()))?;
    if let Some(root) = doc.object_value() {
        for key in ["mcpServers", "servers", "context_servers"] {
            let Some(servers) = root.object_value(key) else {
                continue;
            };
            for prop in servers.properties() {
                let Some(server) = prop.object_value() else {
                    continue;
                };
                // Older Zed versions nested the process under command.path.
                if let Some(process_obj) = server
                    .object_value("command")
                    .filter(|_| key == "context_servers")
                {
                    edit_json(&process_obj, "path", action, &mut counts)?;
                } else {
                    edit_json(&server, "command", action, &mut counts)?;
                }
            }
            break;
        }
    }
    let output = if counts.changed == 0 {
        String::new()
    } else {
        doc.to_string()
    };
    Ok((counts, output))
}

fn edit_json(server: &CstObject, key: &str, action: Action, counts: &mut Counts) -> Result<()> {
    let Some(command) = server
        .get(key)
        .and_then(|p| p.value())
        .and_then(|v| v.as_string_lit())
    else {
        return Ok(());
    };
    let Ok(cmd) = command.decoded_value() else {
        return Ok(());
    };
    let args = match server.get("args") {
        None => Vec::new(),
        Some(prop) => {
            let Some(array) = prop.array_value() else {
                return Ok(());
            };
            let Some(values) = array
                .elements()
                .iter()
                .map(|v| v.as_string_lit()?.decoded_value().ok())
                .collect::<Option<Vec<_>>>()
            else {
                return Ok(());
            };
            values
        }
    };
    let Some(edit) = counts.visit(action, &cmd, &args) else {
        return Ok(());
    };
    let array = server
        .array_value_or_create("args")
        .context("invalid MCP arguments")?;
    command.set_raw_value(serde_json::to_string(&edit.command)?);
    if edit.remove == args.len() && edit.remove > 0 {
        if let Some(prop) = server.get("args") {
            prop.remove();
        }
    } else {
        for node in array.elements().into_iter().take(edit.remove) {
            node.remove();
        }
        for arg in edit.prepend.into_iter().rev() {
            // Use JSON escaping for Windows paths and control characters.
            let lit = array
                .insert(0, "".into())
                .as_string_lit()
                .context("cannot insert MCP argument")?;
            lit.set_raw_value(serde_json::to_string(&arg)?);
        }
    }
    Ok(())
}

fn edit_toml(
    server: &mut dyn toml_edit::TableLike,
    action: Action,
    counts: &mut Counts,
) -> Option<()> {
    use toml_edit::{Array, Item, Value};
    let cmd = server.get("command")?.as_str()?;
    let args = match server.get("args") {
        None => Vec::new(),
        Some(v) => v
            .as_array()?
            .iter()
            .map(|v| Some(v.as_str()?.to_owned()))
            .collect::<Option<Vec<_>>>()?,
    };
    let edit = counts.visit(action, cmd, &args)?;
    let command = server.get_mut("command")?.as_value_mut()?;
    let decor = command.decor().clone();
    *command = Value::from(edit.command);
    *command.decor_mut() = decor;
    if edit.remove == args.len() && edit.remove > 0 {
        server.remove("args");
    } else {
        if !server.contains_key("args") {
            server.insert("args", Item::Value(Value::Array(Array::new())));
        }
        let array = server.get_mut("args")?.as_array_mut()?;
        for _ in 0..edit.remove {
            array.remove(0);
        }
        for arg in edit.prepend.into_iter().rev() {
            array.insert(0, arg);
        }
    }
    Some(())
}

fn backup_and_write(path: &Path, formatted: &str) -> Result<()> {
    let mut backup = path.as_os_str().to_owned();
    backup.push(".agent-gate.bak");
    fs::copy(path, &backup).with_context(|| format!("cannot back up {}", path.display()))?;
    fs::write(path, formatted).with_context(|| format!("cannot write {}", path.display()))?;
    Ok(())
}

/// Wrap all unwrapped stdio MCP servers in a single config file (JSON, Zed JSONC, or Codex TOML).
/// Fails closed if the adjacent `.agent-gate.bak` backup cannot be created.
pub fn wrap_file(path: &Path, bin: &str, policy_str: &str) -> Result<usize> {
    let text =
        fs::read_to_string(path).with_context(|| format!("cannot read {}", path.display()))?;
    let (counts, formatted) = process(
        path,
        &text,
        Action::Wrap {
            bin,
            policy: policy_str,
        },
    )?;
    if counts.changed == 0 {
        return Ok(0);
    }
    backup_and_write(path, &formatted)?;
    Ok(counts.changed)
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
        let action = if undo {
            Action::Undo
        } else {
            Action::Wrap {
                bin: &bin,
                policy: &policy_str,
            }
        };
        let (counts, formatted) = process(&path, &text, action)?;
        let changed = counts.changed;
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
        backup_and_write(&path, &formatted)?;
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
    use serde_json::{json, Value};

    #[test]
    fn wrap_and_unwrap_roundtrip_is_idempotent_and_skips_http_servers() {
        let original = json!({
            "mcpServers": {
                "fs": { "command": "npx", "args": ["-y", "@mcp/fs", "/tmp"] },
                "remote": { "url": "https://mcp.example.com/sse" }
            }
        });
        let path = Path::new("mcp.json");
        let wrap = Action::Wrap {
            bin: "agent-gate",
            policy: "/etc/ag.yaml",
        };
        let (counts, text) = process(path, &original.to_string(), wrap).unwrap();
        assert_eq!(counts.changed, 1);
        let root: Value = serde_json::from_str(&text).unwrap();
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
        assert_eq!(
            root["mcpServers"]["remote"]["url"],
            "https://mcp.example.com/sse"
        );
        // Second wrap is a no-op.
        assert_eq!(process(path, &text, wrap).unwrap().0.changed, 0);

        // Unwrap restores original command + args cleanly.
        let (counts, restored) = process(path, &text, Action::Undo).unwrap();
        assert_eq!(counts.changed, 1);
        let root: Value = serde_json::from_str(&restored).unwrap();
        assert_eq!(root, original);
        assert_eq!(root["mcpServers"]["fs"]["command"], "npx");
        assert_eq!(
            root["mcpServers"]["fs"]["args"],
            json!(["-y", "@mcp/fs", "/tmp"])
        );
    }

    #[test]
    fn zed_jsonc_preserves_comments_across_wrap_and_undo() {
        let jsonc = r#"{
  // Keep user settings comment
  "theme": "One Dark",
  "context_servers": {
    "local": { "command": "npx", "args": ["-y", /* keep */ "a//b"] },
    "legacy": { "command": { "path": "C:\\tools\\server.exe" } },
    "remote": { "url": "https://example.org/mcp" },
  },
}
"#;
        let path = Path::new("settings.json");
        let wrap = Action::Wrap {
            bin: "agent-gate",
            policy: "/etc/ag.yaml",
        };
        let (c1, wrapped) = process(path, jsonc, wrap).unwrap();
        assert_eq!(c1.total, 2);
        assert_eq!(c1.changed, 2);
        assert!(wrapped.contains("// Keep user settings comment"));
        assert!(wrapped.contains("/* keep */"));
        assert_eq!(process(path, &wrapped, wrap).unwrap().0.changed, 0);

        let (c2, restored) = process(path, &wrapped, Action::Undo).unwrap();
        assert_eq!(c2.changed, 2);
        assert!(restored.contains("// Keep user settings comment"));
        assert!(restored.contains("/* keep */"));
        assert_eq!(
            jsonc_parser::parse_to_value(&restored, &Default::default()).unwrap(),
            jsonc_parser::parse_to_value(jsonc, &Default::default()).unwrap()
        );
    }

    #[test]
    fn codex_toml_preserves_multiline_arrays_and_comments() {
        let toml = r#"# Keep model settings
model = "gpt-5"
[mcp_servers."test.server"]
command = "uvx" # local command
args = [
    "example", # keep
    "a#b",
]
[mcp_servers."test.server".env]
A = "1"
[mcp_servers.remote]
url = "https://example.org/mcp"
"#;
        let path = Path::new("config.toml");
        let wrap = Action::Wrap {
            bin: "agent-gate",
            policy: "/etc/ag.yaml",
        };
        let (c1, wrapped) = process(path, toml, wrap).unwrap();
        assert_eq!(c1.total, 1);
        assert_eq!(c1.changed, 1);
        assert!(wrapped.contains("# Keep model settings"));
        assert!(wrapped.contains("# local command"));
        assert!(wrapped.contains("# keep"));
        assert_eq!(process(path, &wrapped, wrap).unwrap().0.changed, 0);

        let (c2, restored) = process(path, &wrapped, Action::Undo).unwrap();
        assert_eq!(c2.changed, 1);
        assert_eq!(restored, toml);
    }
}
