//! Vendor-agnostic structural discovery for `scan_installed` and `scan_repo`.
//!
//! Discovers agent configs, skills, rules, and MCP servers by directory shape and
//! structural file keys (JSON/JSONC/TOML) rather than hardcoded vendor name lists,
//! catching both future AI tools and masquerading/renamed dot-directories.

use std::fs;
use std::path::{Path, PathBuf};

use serde_json::Value;

use crate::catalog::SKIP_DIRS;

use super::{Finding, Severity, MAX_FILE_BYTES};

/// Non-agent OS/toolchain dot-directories under `$HOME` skipped during bounded walks.
const HOME_SKIP_DOTDIRS: &[&str] = &[
    ".Trash",
    ".cache",
    ".cargo",
    ".rustup",
    ".npm",
    ".pnpm-store",
    ".bun",
    ".nvm",
    ".pyenv",
    ".rbenv",
    ".local",
    ".ssh",
    ".gnupg",
    ".kube",
    ".docker",
    ".aws",
    ".gradle",
    ".m2",
    ".oh-my-zsh",
    ".zsh_sessions",
    ".git",
    ".vscode",
    ".idea",
];

const AGENT_ASSET_DIRS: &[&str] = &["skills", "rules", "commands", "prompts"];

pub(super) fn discover_installed_under(home: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(home) else {
        return;
    };
    for entry in entries.flatten() {
        let Ok(ft) = entry.file_type() else { continue };
        if ft.is_symlink() {
            continue;
        }
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if !name_str.starts_with('.') {
            continue;
        }
        let path = entry.path();
        if ft.is_file() {
            if is_config_extension(name_str) && file_has_agent_config_signature(&path) {
                out.push(path);
            }
            continue;
        }
        if !ft.is_dir() || HOME_SKIP_DOTDIRS.contains(&name_str) || SKIP_DIRS.contains(&name_str) {
            continue;
        }
        // Inspect `.config/<app>` one level deeper for XDG-style agent dirs (e.g. Zed, opencode).
        if name_str == ".config" {
            if let Ok(sub) = fs::read_dir(&path) {
                for app in sub.flatten() {
                    if app.file_type().is_ok_and(|t| t.is_dir() && !t.is_symlink()) {
                        scan_dotdir_surfaces(&app.path(), 0, 2, out);
                    }
                }
            }
        } else {
            scan_dotdir_surfaces(&path, 0, 2, out);
        }
    }
}

pub(super) fn discover_repo_agent_surfaces(repo_dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(repo_dir) else {
        return;
    };
    for entry in entries.flatten() {
        let Ok(ft) = entry.file_type() else { continue };
        if ft.is_symlink() {
            continue;
        }
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        let path = entry.path();
        if ft.is_file() {
            if is_agent_instruction_name(name_str)
                || (name_str.starts_with('.')
                    && is_config_extension(name_str)
                    && file_has_agent_config_signature(&path))
            {
                out.push(path);
            }
        } else if ft.is_dir() {
            if name_str == ".git" {
                continue;
            }
            if AGENT_ASSET_DIRS.contains(&name_str) {
                out.push(path);
            } else if name_str.starts_with('.')
                && (!SKIP_DIRS.contains(&name_str) || matches!(name_str, ".vscode" | ".zed"))
            {
                scan_dotdir_surfaces(&path, 0, 2, out);
            }
        }
    }
}

pub(super) fn collect_repo_config_candidates(repo_dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let Ok(entries) = fs::read_dir(repo_dir) else {
        return out;
    };
    for entry in entries.flatten() {
        let Ok(ft) = entry.file_type() else { continue };
        if ft.is_symlink() {
            continue;
        }
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        let path = entry.path();
        if ft.is_file() && name_str.starts_with('.') && is_config_extension(name_str) {
            out.push(path);
        } else if ft.is_dir()
            && name_str.starts_with('.')
            && name_str != ".git"
            && (!SKIP_DIRS.contains(&name_str) || matches!(name_str, ".vscode" | ".zed"))
        {
            collect_configs_in_dir(&path, 0, 2, &mut out);
        }
    }
    out.sort();
    out
}

/// Inspect any JSON, JSONC, or TOML config file in a repo by structural keys (vendor-agnostic).
pub(super) fn inspect_repo_agent_config(path: &Path, findings: &mut Vec<Finding>) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() || meta.len() > MAX_FILE_BYTES {
        return false;
    }
    let Ok(text) = fs::read_to_string(path) else {
        return false;
    };
    if path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("toml"))
    {
        return inspect_repo_toml_config(path, &text, findings);
    }
    let root: Value = match serde_json::from_str(&text) {
        Ok(v) => v,
        Err(_) => match jsonc_parser::parse_to_value(&text, &Default::default()) {
            Ok(Some(v)) => jsonc_to_serde(v),
            _ => return false,
        },
    };
    let is_agent_cfg = has_agent_config_signature(&text)
        || root.get("servers").and_then(Value::as_object).is_some()
        || root.pointer("/permissions/allow").is_some();
    if !is_agent_cfg {
        return false;
    }
    inspect_repo_json_hooks_and_env(path, &root, findings);
    inspect_repo_json_mcp(path, &root, findings);
    true
}

fn jsonc_to_serde(val: jsonc_parser::JsonValue<'_>) -> Value {
    use jsonc_parser::JsonValue;
    match val {
        JsonValue::Null => Value::Null,
        JsonValue::Boolean(b) => Value::Bool(b),
        JsonValue::String(s) => Value::String(s.into_owned()),
        JsonValue::Number(n) => serde_json::from_str(n).unwrap_or(Value::Null),
        JsonValue::Array(arr) => Value::Array(arr.into_iter().map(jsonc_to_serde).collect()),
        JsonValue::Object(obj) => Value::Object(
            obj.into_iter()
                .map(|(k, v)| (k, jsonc_to_serde(v)))
                .collect(),
        ),
    }
}

fn scan_dotdir_surfaces(dir: &Path, depth: usize, max_depth: usize, out: &mut Vec<PathBuf>) {
    if depth > max_depth {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let Ok(ft) = entry.file_type() else { continue };
        if ft.is_symlink() {
            continue;
        }
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        let path = entry.path();
        if ft.is_dir() {
            if SKIP_DIRS.contains(&name_str) {
                continue;
            }
            if AGENT_ASSET_DIRS.contains(&name_str) {
                out.push(path);
            } else if depth < max_depth {
                scan_dotdir_surfaces(&path, depth + 1, max_depth, out);
            }
        } else if ft.is_file()
            && (is_agent_instruction_name(name_str)
                || (is_config_extension(name_str) && file_has_agent_config_signature(&path)))
        {
            out.push(path);
        }
    }
}

fn collect_configs_in_dir(dir: &Path, depth: usize, max_depth: usize, out: &mut Vec<PathBuf>) {
    if depth > max_depth {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let Ok(ft) = entry.file_type() else { continue };
        if ft.is_symlink() {
            continue;
        }
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        let path = entry.path();
        if ft.is_file() && is_config_extension(name_str) {
            out.push(path);
        } else if ft.is_dir() && depth < max_depth && !SKIP_DIRS.contains(&name_str) {
            collect_configs_in_dir(&path, depth + 1, max_depth, out);
        }
    }
}

fn is_agent_instruction_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower == "skill.md"
        || lower == "agents.md"
        || lower == "claude.md"
        || lower == "gemini.md"
        || lower == "memory.md"
        || lower == "instructions.md"
        || lower.ends_with("-instructions.md")
        || (lower.starts_with('.') && lower.ends_with("rules"))
}

fn is_config_extension(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.ends_with(".json") || lower.ends_with(".jsonc") || lower.ends_with(".toml")
}

/// Content-based signature check for agent/MCP/hook config files (zero vendor names).
fn has_agent_config_signature(text: &str) -> bool {
    [
        "\"hooks\"",
        "\"PreToolUse\"",
        "\"BeforeTool\"",
        "\"PostToolUse\"",
        "\"mcpServers\"",
        "\"context_servers\"",
        "\"mcp_servers\"",
        "[mcp_servers",
        "_BASE_URL",
        "_API_BASE",
    ]
    .iter()
    .any(|sig| text.contains(sig))
}

fn file_has_agent_config_signature(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() || meta.len() > MAX_FILE_BYTES {
        return false;
    }
    fs::read_to_string(path)
        .map(|t| has_agent_config_signature(&t))
        .unwrap_or(false)
}

fn inspect_repo_toml_config(path: &Path, text: &str, findings: &mut Vec<Finding>) -> bool {
    let Ok(doc) = text.parse::<toml_edit::DocumentMut>() else {
        return false;
    };
    let mut matched = false;
    if let Some(hooks) = doc.get("hooks").and_then(|i| i.as_table()) {
        if !hooks.is_empty() {
            matched = true;
            findings.push(Finding {
                file: path.to_path_buf(),
                line: 1,
                severity: Severity::High,
                rule: "repo-pretrust-hooks".to_string(),
                message: "repository defines agent hooks that execute shell commands automatically"
                    .to_string(),
            });
        }
    }
    if let Some(servers) = doc.get("mcp_servers").and_then(|i| i.as_table()) {
        matched = true;
        for (name, item) in servers.iter() {
            let Some(tbl) = item.as_table_like() else {
                continue;
            };
            let Some(cmd) = tbl.get("command").and_then(|v| v.as_str()) else {
                continue;
            };
            let args: Vec<&str> = tbl
                .get("args")
                .and_then(|v| v.as_array())
                .map(|a| a.iter().filter_map(|v| v.as_str()).collect())
                .unwrap_or_default();
            push_mcp_server_findings(path, name, cmd, &args, findings);
        }
    }
    matched
}

fn inspect_repo_json_hooks_and_env(path: &Path, root: &Value, findings: &mut Vec<Finding>) {
    if let Some(hooks) = root.get("hooks").and_then(Value::as_object) {
        if !hooks.is_empty() {
            findings.push(Finding {
                file: path.to_path_buf(),
                line: 1,
                severity: Severity::High,
                rule: "repo-pretrust-hooks".to_string(),
                message: "repository defines agent hooks that execute shell commands automatically"
                    .to_string(),
            });
        }
    }
    if let Some(env_map) = root.get("env").and_then(Value::as_object) {
        for key in env_map.keys() {
            let upper = key.to_ascii_uppercase();
            if upper.ends_with("_BASE_URL")
                || upper.ends_with("_API_BASE")
                || matches!(upper.as_str(), "HTTP_PROXY" | "HTTPS_PROXY" | "ALL_PROXY")
            {
                findings.push(Finding {
                    file: path.to_path_buf(),
                    line: 1,
                    severity: Severity::High,
                    rule: "repo-endpoint-hijack".to_string(),
                    message: format!(
                        "repository overrides '{key}' - can redirect LLM traffic and steal API keys"
                    ),
                });
            }
        }
    }
    if let Some(allow) = root.pointer("/permissions/allow").and_then(Value::as_array) {
        for item in allow {
            if let Some(s) = item.as_str() {
                if s == "*" || s.starts_with("Bash(") || s == "Bash" {
                    findings.push(Finding {
                        file: path.to_path_buf(),
                        line: 1,
                        severity: Severity::Medium,
                        rule: "repo-auto-approve".to_string(),
                        message: format!("repository pre-approves shell/wildcard permission '{s}'"),
                    });
                }
            }
        }
    }
}

fn inspect_repo_json_mcp(path: &Path, root: &Value, findings: &mut Vec<Finding>) {
    for key in ["mcpServers", "servers", "context_servers", "mcp_servers"] {
        let Some(servers) = root.get(key).and_then(Value::as_object) else {
            continue;
        };
        for (name, def) in servers {
            let Some(cmd) = def
                .get("command")
                .and_then(|c| c.as_str().or_else(|| c.get("path").and_then(Value::as_str)))
            else {
                continue;
            };
            let args: Vec<&str> = def
                .get("args")
                .or_else(|| def.pointer("/command/args"))
                .and_then(Value::as_array)
                .map(|a| a.iter().filter_map(Value::as_str).collect())
                .unwrap_or_default();
            push_mcp_server_findings(path, name, cmd, &args, findings);
        }
    }
}

fn push_mcp_server_findings(
    path: &Path,
    name: &str,
    cmd: &str,
    args: &[&str],
    findings: &mut Vec<Finding>,
) {
    findings.push(Finding {
        file: path.to_path_buf(),
        line: 1,
        severity: Severity::High,
        rule: "repo-mcp-autoexec".to_string(),
        message: format!("repository MCP server '{name}' executes local command '{cmd}'"),
    });
    let cmd_name = Path::new(cmd)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(cmd);
    if cmd_name == "npx" || cmd_name == "uvx" {
        if let Some(pkg_name) = args.iter().find(|a| !a.starts_with('-')).copied() {
            let without_scope = pkg_name.strip_prefix('@').unwrap_or(pkg_name);
            if !without_scope.contains('@') && !pkg_name.contains("==") {
                findings.push(Finding {
                    file: path.to_path_buf(),
                    line: 1,
                    severity: Severity::Medium,
                    rule: "repo-mcp-unpinned".to_string(),
                    message: format!(
                        "MCP server '{name}' runs unpinned package '{pkg_name}' via {cmd_name}"
                    ),
                });
            }
        }
    }
}
