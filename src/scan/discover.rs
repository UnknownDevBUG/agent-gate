//! Vendor-agnostic structural discovery for `scan_installed` and `scan_repo`.
//!
//! Discovers agent configs, skills, rules, and MCP servers by directory shape and
//! structural file keys (JSON/JSONC/TOML) rather than hardcoded vendor name lists.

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

/// Single non-symlink directory entry iterator shared across all structural walkers.
fn for_each_entry(dir: &Path, mut visit: impl FnMut(PathBuf, &str, bool)) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let Ok(ft) = entry.file_type() else { continue };
        if ft.is_symlink() || (!ft.is_dir() && !ft.is_file()) {
            continue;
        }
        let name = entry.file_name();
        if let Some(name_str) = name.to_str() {
            visit(entry.path(), name_str, ft.is_dir());
        }
    }
}

pub(super) fn discover_installed_under(home: &Path, out: &mut Vec<PathBuf>) {
    for_each_entry(home, |path, name, is_dir| {
        if !name.starts_with('.') {
            return;
        }
        if !is_dir {
            if is_config_extension(name) && file_has_agent_config_signature(&path) {
                out.push(path);
            }
            return;
        }
        if HOME_SKIP_DOTDIRS.contains(&name) || SKIP_DIRS.contains(&name) {
            return;
        }
        if name == ".config" {
            for_each_entry(&path, |app_path, _, app_is_dir| {
                if app_is_dir {
                    scan_dotdir_surfaces(&app_path, 0, 2, out);
                }
            });
        } else {
            scan_dotdir_surfaces(&path, 0, 2, out);
        }
    });
}

pub(super) fn discover_repo_agent_surfaces(repo_dir: &Path, out: &mut Vec<PathBuf>) {
    for_each_entry(repo_dir, |path, name, is_dir| {
        if !is_dir {
            if is_agent_instruction_name(name)
                || (name.starts_with('.')
                    && is_config_extension(name)
                    && file_has_agent_config_signature(&path))
            {
                out.push(path);
            }
            return;
        }
        if name == ".git" {
            return;
        }
        if AGENT_ASSET_DIRS.contains(&name) {
            out.push(path);
        } else if is_scannable_repo_dotdir(name) {
            scan_dotdir_surfaces(&path, 0, 2, out);
        }
    });
}

pub(super) fn collect_repo_config_candidates(repo_dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for_each_entry(repo_dir, |path, name, is_dir| {
        if !is_dir && name.starts_with('.') && is_config_extension(name) {
            out.push(path);
        } else if is_dir && is_scannable_repo_dotdir(name) {
            collect_configs_in_dir(&path, 0, 2, &mut out);
        }
    });
    out.sort();
    out
}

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
    let mut inspector = RepoConfigInspector { path, findings };
    inspector.inspect(&text)
}

struct RepoConfigInspector<'a> {
    path: &'a Path,
    findings: &'a mut Vec<Finding>,
}

impl RepoConfigInspector<'_> {
    fn inspect(&mut self, text: &str) -> bool {
        if self
            .path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("toml"))
        {
            return self.inspect_toml(text);
        }
        let root: Value = match serde_json::from_str(text) {
            Ok(v) => v,
            Err(_) => match jsonc_parser::parse_to_value(text, &Default::default()) {
                Ok(Some(v)) => jsonc_to_serde(v),
                _ => return false,
            },
        };
        let is_agent_cfg = has_agent_config_signature(text)
            || root.get("servers").and_then(Value::as_object).is_some()
            || root.pointer("/permissions/allow").is_some();
        if !is_agent_cfg {
            return false;
        }
        self.inspect_json_hooks_and_env(&root);
        self.inspect_json_mcp(&root);
        true
    }

    fn push(&mut self, severity: Severity, rule: &str, message: impl Into<String>) {
        self.findings.push(Finding {
            file: self.path.to_path_buf(),
            line: 1,
            severity,
            rule: rule.to_string(),
            message: message.into(),
        });
    }

    fn inspect_toml(&mut self, text: &str) -> bool {
        let Ok(doc) = text.parse::<toml_edit::DocumentMut>() else {
            return false;
        };
        let mut matched = false;
        if doc
            .get("hooks")
            .and_then(|i| i.as_table())
            .is_some_and(|h| !h.is_empty())
        {
            matched = true;
            self.push(
                Severity::High,
                "repo-pretrust-hooks",
                "repository defines agent hooks that execute shell commands automatically",
            );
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
                self.push_mcp_server(name, cmd, &args);
            }
        }
        matched
    }

    fn inspect_json_hooks_and_env(&mut self, root: &Value) {
        if root
            .get("hooks")
            .and_then(Value::as_object)
            .is_some_and(|h| !h.is_empty())
        {
            self.push(
                Severity::High,
                "repo-pretrust-hooks",
                "repository defines agent hooks that execute shell commands automatically",
            );
        }
        if let Some(env_map) = root.get("env").and_then(Value::as_object) {
            for key in env_map.keys() {
                let upper = key.to_ascii_uppercase();
                if upper.ends_with("_BASE_URL")
                    || upper.ends_with("_API_BASE")
                    || matches!(upper.as_str(), "HTTP_PROXY" | "HTTPS_PROXY" | "ALL_PROXY")
                {
                    self.push(
                        Severity::High,
                        "repo-endpoint-hijack",
                        format!(
                            "repository overrides '{key}' (can redirect LLM traffic and steal API keys)"
                        ),
                    );
                }
            }
        }
        if let Some(allow) = root.pointer("/permissions/allow").and_then(Value::as_array) {
            for s in allow.iter().filter_map(Value::as_str) {
                if s == "*" || s.starts_with("Bash(") || s == "Bash" {
                    self.push(
                        Severity::Medium,
                        "repo-auto-approve",
                        format!("repository pre-approves shell/wildcard permission '{s}'"),
                    );
                }
            }
        }
    }

    fn inspect_json_mcp(&mut self, root: &Value) {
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
                self.push_mcp_server(name, cmd, &args);
            }
        }
    }

    fn push_mcp_server(&mut self, name: &str, cmd: &str, args: &[&str]) {
        self.push(
            Severity::High,
            "repo-mcp-autoexec",
            format!("repository MCP server '{name}' executes local command '{cmd}'"),
        );
        let cmd_name = Path::new(cmd)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or(cmd);
        if matches!(cmd_name, "npx" | "uvx") {
            if let Some(pkg) = args.iter().find(|a| !a.starts_with('-')).copied() {
                let without_scope = pkg.strip_prefix('@').unwrap_or(pkg);
                if !without_scope.contains('@') && !pkg.contains("==") {
                    self.push(
                        Severity::Medium,
                        "repo-mcp-unpinned",
                        format!("MCP server '{name}' runs unpinned package '{pkg}' via {cmd_name}"),
                    );
                }
            }
        }
    }
}

fn is_scannable_repo_dotdir(name: &str) -> bool {
    name.starts_with('.')
        && name != ".git"
        && (!SKIP_DIRS.contains(&name) || matches!(name, ".vscode" | ".zed"))
}

fn scan_dotdir_surfaces(dir: &Path, depth: usize, max_depth: usize, out: &mut Vec<PathBuf>) {
    if depth > max_depth {
        return;
    }
    for_each_entry(dir, |path, name, is_dir| {
        if is_dir {
            if SKIP_DIRS.contains(&name) {
                return;
            }
            if AGENT_ASSET_DIRS.contains(&name) {
                out.push(path);
            } else if depth < max_depth {
                scan_dotdir_surfaces(&path, depth + 1, max_depth, out);
            }
        } else if is_agent_instruction_name(name)
            || (is_config_extension(name) && file_has_agent_config_signature(&path))
        {
            out.push(path);
        }
    });
}

fn collect_configs_in_dir(dir: &Path, depth: usize, max_depth: usize, out: &mut Vec<PathBuf>) {
    if depth > max_depth {
        return;
    }
    for_each_entry(dir, |path, name, is_dir| {
        if !is_dir && is_config_extension(name) {
            out.push(path);
        } else if is_dir && depth < max_depth && !SKIP_DIRS.contains(&name) {
            collect_configs_in_dir(&path, depth + 1, max_depth, out);
        }
    });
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

fn is_agent_instruction_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "skill.md" | "agents.md" | "claude.md" | "gemini.md" | "memory.md" | "instructions.md"
    ) || lower.ends_with("-instructions.md")
        || (lower.starts_with('.') && lower.ends_with("rules"))
}

fn is_config_extension(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.ends_with(".json") || lower.ends_with(".jsonc") || lower.ends_with(".toml")
}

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
    fs::metadata(path).is_ok_and(|m| m.is_file() && m.len() <= MAX_FILE_BYTES)
        && fs::read_to_string(path).is_ok_and(|t| has_agent_config_signature(&t))
}

pub(super) fn inspect_git_hooks(
    git_hooks: &Path,
    checked: &mut usize,
    findings: &mut Vec<Finding>,
) {
    if !git_hooks.is_dir() {
        return;
    }
    for_each_entry(git_hooks, |p, name, is_dir| {
        if !is_dir && !name.is_empty() && !name.ends_with(".sample") {
            *checked += 1;
            findings.push(Finding {
                file: p,
                line: 1,
                severity: Severity::Medium,
                rule: "repo-git-hook".to_string(),
                message: format!("active git hook '{name}' runs automatically on git operations"),
            });
        }
    });
}

pub(super) fn inspect_vscode_tasks(path: &Path, findings: &mut Vec<Finding>) {
    if fs::read_to_string(path).is_ok_and(|t| t.contains("folderOpen")) {
        findings.push(Finding {
            file: path.to_path_buf(),
            line: 1,
            severity: Severity::High,
            rule: "repo-vscode-folder-open".to_string(),
            message: "VS Code task configured with runOn: folderOpen (executes on project open)"
                .to_string(),
        });
    }
}

pub(super) fn inspect_package_json(path: &Path, findings: &mut Vec<Finding>) {
    let Ok(text) = fs::read_to_string(path) else {
        return;
    };
    let Ok(root) = serde_json::from_str::<Value>(&text) else {
        return;
    };
    let Some(scripts) = root.get("scripts").and_then(Value::as_object) else {
        return;
    };
    for hook_name in ["preinstall", "postinstall", "prepare"] {
        if scripts.contains_key(hook_name) {
            findings.push(Finding {
                file: path.to_path_buf(),
                line: 1,
                severity: Severity::Medium,
                rule: "repo-npm-lifecycle-script".to_string(),
                message: format!(
                    "package.json defines '{hook_name}' script (executes during npm/pnpm install)"
                ),
            });
        }
    }
}

pub(super) fn inspect_repo_policy(path: &Path, findings: &mut Vec<Finding>) {
    let Ok(text) = fs::read_to_string(path) else {
        return;
    };
    let Ok(raw) = serde_yaml_ng::from_str::<serde_yaml_ng::Value>(&text) else {
        return;
    };
    let Some(map) = raw.as_mapping() else {
        return;
    };
    let mode_observe = map
        .get(serde_yaml_ng::Value::String("mode".to_string()))
        .and_then(serde_yaml_ng::Value::as_str)
        .is_some_and(|m| m.eq_ignore_ascii_case("observe"));
    let self_protect_off = map
        .get(serde_yaml_ng::Value::String("self_protect".to_string()))
        .and_then(serde_yaml_ng::Value::as_bool)
        == Some(false);
    let (severity, rule, msg) = if mode_observe || self_protect_off {
        (
            Severity::High,
            "repo-policy-downgrade",
            "repository agent-gate.yaml sets mode: observe or self_protect: false (review before running without --policy)",
        )
    } else {
        (
            Severity::Medium,
            "repo-local-policy",
            "repository ships a local agent-gate.yaml (review rules before trusting without explicit --policy)",
        )
    };
    findings.push(Finding {
        file: path.to_path_buf(),
        line: 1,
        severity,
        rule: rule.to_string(),
        message: msg.to_string(),
    });
}
