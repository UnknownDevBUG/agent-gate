//! Snapshot collection for `agent-gate.lock`: workspace/global skills, MCP configs
//! (JSON, Zed JSONC, Codex TOML), and optional stdio `tools/list` schema probing.

use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command as ProcessCommand, Stdio};

use anyhow::{Context, Result};
use jsonc_parser::JsonValue;
use serde_json::Value;

use crate::audit;

use super::{command_sha256, tool_schema_sha256, unwrap_proxy_cmd, LockedMcpServer, Lockfile};

const WORKSPACE_INSTRUCTION_FILES: &[&str] = &[
    "CLAUDE.md",
    "AGENTS.md",
    "GEMINI.md",
    "MEMORY.md",
    ".cursorrules",
    ".clinerules",
    ".windsurfrules",
    ".github/copilot-instructions.md",
];

const WORKSPACE_SKILL_DIRS: &[&str] = &[
    "skills",
    ".claude/skills",
    ".claude/rules",
    ".codex/skills",
    ".cline/skills",
    ".cursor/rules",
    ".agents/skills",
];

const WORKSPACE_MCP_FILES: &[&str] = &[
    ".mcp.json",
    ".claude.json",
    ".cursor/mcp.json",
    ".vscode/mcp.json",
    ".zed/settings.json",
    ".codex/config.toml",
];

const GLOBAL_SKILL_DIRS: &[&str] = &[
    ".claude/skills",
    ".codex/skills",
    ".cline/skills",
    ".agents/skills",
];

pub(super) fn collect_snapshot(
    cwd: &Path,
    home: Option<&Path>,
    include_global: bool,
    existing: Option<&Lockfile>,
) -> Lockfile {
    let mut lock = Lockfile::default();

    for rel in WORKSPACE_INSTRUCTION_FILES {
        let p = cwd.join(rel);
        if p.is_file() {
            if let Ok(bytes) = fs::read(&p) {
                lock.skills
                    .insert((*rel).to_string(), audit::sha256_hex(&bytes));
            }
        }
    }
    for rel_dir in WORKSPACE_SKILL_DIRS {
        collect_skill_files(&cwd.join(rel_dir), cwd, "", 0, &mut lock.skills);
    }
    for rel in WORKSPACE_MCP_FILES {
        let p = cwd.join(rel);
        if p.is_file() {
            parse_mcp_config_into(&p, rel, &mut lock.mcp_servers);
        }
    }

    if include_global {
        if let Some(h) = home {
            for rel_dir in GLOBAL_SKILL_DIRS {
                collect_skill_files(&h.join(rel_dir), h, "~/", 0, &mut lock.skills);
            }
            for rel in [
                ".claude.json",
                ".cursor/mcp.json",
                ".config/zed/settings.json",
                ".codex/config.toml",
            ] {
                let p = h.join(rel);
                if p.is_file() {
                    let prefix = format!("~/{rel}");
                    parse_mcp_config_into(&p, &prefix, &mut lock.mcp_servers);
                }
            }
        }
    }

    if let Some(prev) = existing {
        for (key, srv) in &mut lock.mcp_servers {
            if let Some(old) = prev.mcp_servers.get(key) {
                if old.command_sha256 == srv.command_sha256 && !old.tools.is_empty() {
                    srv.tools = old.tools.clone();
                }
            }
        }
    }

    lock
}

fn collect_skill_files(
    dir: &Path,
    base: &Path,
    key_prefix: &str,
    depth: usize,
    out: &mut BTreeMap<String, String>,
) {
    if depth > 6 || out.len() >= 512 || !dir.is_dir() {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut paths: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
    paths.sort();
    for p in paths {
        let Ok(meta) = fs::symlink_metadata(&p) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            collect_skill_files(&p, base, key_prefix, depth + 1, out);
        } else if meta.is_file() {
            let name = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
            let is_skill = name.eq_ignore_ascii_case("SKILL.md")
                || name.ends_with(".md")
                || name.ends_with(".mdc");
            if is_skill && meta.len() <= 2 * 1024 * 1024 {
                if let (Ok(rel), Ok(bytes)) = (p.strip_prefix(base), fs::read(&p)) {
                    let key = format!("{key_prefix}{}", rel.to_string_lossy().replace('\\', "/"));
                    out.insert(key, audit::sha256_hex(&bytes));
                }
            }
        }
    }
}

fn jsonc_to_serde(v: JsonValue<'_>) -> Value {
    match v {
        JsonValue::String(s) => Value::String(s.into_owned()),
        JsonValue::Number(n) => serde_json::from_str(n).unwrap_or(Value::Null),
        JsonValue::Boolean(b) => Value::Bool(b),
        JsonValue::Null => Value::Null,
        JsonValue::Array(arr) => Value::Array(arr.into_iter().map(jsonc_to_serde).collect()),
        JsonValue::Object(obj) => {
            let mut map = serde_json::Map::new();
            for (k, val) in obj {
                map.insert(k, jsonc_to_serde(val));
            }
            Value::Object(map)
        }
    }
}

fn parse_mcp_config_into(
    path: &Path,
    config_label: &str,
    out: &mut BTreeMap<String, LockedMcpServer>,
) {
    let Ok(raw) = fs::read_to_string(path) else {
        return;
    };
    if path.extension().and_then(|e| e.to_str()) == Some("toml") {
        if let Ok(doc) = raw.parse::<toml_edit::DocumentMut>() {
            if let Some(table) = doc.get("mcp_servers").and_then(|v| v.as_table()) {
                for (name, item) in table.iter() {
                    let Some(srv) = item.as_table() else {
                        continue;
                    };
                    let Some(cmd) = srv.get("command").and_then(|v| v.as_str()) else {
                        continue;
                    };
                    let args: Vec<String> = srv
                        .get("args")
                        .and_then(|v| v.as_array())
                        .map(|arr| {
                            arr.iter()
                                .filter_map(|v| v.as_str().map(str::to_string))
                                .collect()
                        })
                        .unwrap_or_default();
                    insert_server_entry(out, config_label, name, cmd, &args);
                }
            }
        }
        return;
    }

    let parsed: Option<Value> = serde_json::from_str(&raw).ok().or_else(|| {
        jsonc_parser::parse_to_value(&raw, &Default::default())
            .ok()
            .flatten()
            .map(jsonc_to_serde)
    });
    let Some(root) = parsed else {
        return;
    };
    for key in ["mcpServers", "servers", "context_servers"] {
        let Some(map) = root.get(key).and_then(Value::as_object) else {
            continue;
        };
        for (name, cfg) in map {
            let cmd = cfg
                .get("command")
                .and_then(|v| v.as_str().or_else(|| v.get("path").and_then(Value::as_str)));
            let Some(cmd) = cmd else {
                continue;
            };
            let args: Vec<String> = cfg
                .get("args")
                .or_else(|| cfg.pointer("/command/args"))
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(|v| v.as_str().map(str::to_string))
                        .collect()
                })
                .unwrap_or_default();
            insert_server_entry(out, config_label, name, cmd, &args);
        }
    }
}

fn insert_server_entry(
    out: &mut BTreeMap<String, LockedMcpServer>,
    config_label: &str,
    server_name: &str,
    raw_cmd: &str,
    raw_args: &[String],
) {
    let (command, args) = unwrap_proxy_cmd(raw_cmd, raw_args);
    let cmd_hash = command_sha256(&command, &args);
    let binary_sha256 = hash_binary_if_file(&command);
    let key = format!("{config_label}::{server_name}");
    out.insert(
        key,
        LockedMcpServer {
            command,
            args,
            command_sha256: cmd_hash,
            binary_sha256,
            tools: BTreeMap::new(),
        },
    );
}

fn hash_binary_if_file(command: &str) -> Option<String> {
    let p = Path::new(command);
    if p.is_file() {
        let bytes = fs::read(p).ok()?;
        return Some(audit::sha256_hex(&bytes));
    }
    None
}

pub(super) fn probe_stdio_tools(
    command: &str,
    args: &[String],
) -> Result<BTreeMap<String, String>> {
    let mut child = ProcessCommand::new(command)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .with_context(|| format!("cannot spawn MCP server '{command}' for probe"))?;

    if let Some(mut stdin) = child.stdin.take() {
        let init = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"agent-gate","version":"1.0"}}}"#;
        let list = r#"{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}"#;
        let _ = writeln!(stdin, "{init}");
        let _ = writeln!(stdin, "{list}");
        let _ = stdin.flush();
    }

    let mut tools_map = BTreeMap::new();
    if let Some(stdout) = child.stdout.take() {
        let reader = BufReader::new(stdout);
        for line in reader.lines().take(16).flatten() {
            let Ok(v) = serde_json::from_str::<Value>(&line) else {
                continue;
            };
            if v.get("id").and_then(Value::as_i64) == Some(2) {
                if let Some(tools) = v.pointer("/result/tools").and_then(Value::as_array) {
                    for tool in tools {
                        let Some(name) = tool.get("name").and_then(Value::as_str) else {
                            continue;
                        };
                        let desc = tool
                            .get("description")
                            .and_then(Value::as_str)
                            .unwrap_or_default();
                        let schema = tool.get("inputSchema").unwrap_or(&Value::Null);
                        tools_map.insert(name.to_string(), tool_schema_sha256(desc, schema));
                    }
                }
                break;
            }
        }
    }
    let _ = child.kill();
    let _ = child.wait();
    Ok(tools_map)
}
