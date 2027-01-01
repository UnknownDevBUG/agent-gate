//! Supply-Chain Lockfile (`agent-gate.lock`, OWASP ASI04, Issue #26).
//!
//! Pins cryptographic SHA-256 hashes of MCP server commands/binaries, MCP tool schemas
//! (`description` + canonical `inputSchema`), and skill/instruction files so silent updates
//! or rug pulls fail closed during `agent-gate lockfile verify` and runtime `mcp-proxy`.

mod collect;

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::audit;

pub const DEFAULT_LOCKFILE: &str = "agent-gate.lock";
pub const LOCKFILE_VERSION: u32 = 1;

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct Lockfile {
    pub version: u32,
    #[serde(default)]
    pub mcp_servers: BTreeMap<String, LockedMcpServer>,
    #[serde(default)]
    pub skills: BTreeMap<String, String>,
}

impl Default for Lockfile {
    fn default() -> Self {
        Self {
            version: LOCKFILE_VERSION,
            mcp_servers: BTreeMap::new(),
            skills: BTreeMap::new(),
        }
    }
}

#[derive(Debug, Clone, Default, Deserialize, Serialize, PartialEq, Eq)]
pub struct LockedMcpServer {
    pub command: String,
    #[serde(default)]
    pub args: Vec<String>,
    pub command_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binary_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub tools: BTreeMap<String, String>,
}

#[derive(Debug, Clone)]
pub struct LockfileOptions {
    pub action: String,
    pub file: PathBuf,
    pub global: bool,
    pub probe: bool,
}

/// Canonicalize a JSON value (recursively sorting object keys) so schema hashing is deterministic.
pub fn canonical_json(value: &Value) -> Value {
    match value {
        Value::Object(map) => {
            let mut sorted = BTreeMap::new();
            for (k, v) in map {
                sorted.insert(k.clone(), canonical_json(v));
            }
            let mut out = serde_json::Map::new();
            for (k, v) in sorted {
                out.insert(k, v);
            }
            Value::Object(out)
        }
        Value::Array(arr) => Value::Array(arr.iter().map(canonical_json).collect()),
        other => other.clone(),
    }
}

/// Compute deterministic SHA-256 hash for an MCP tool's `(description, inputSchema)`.
pub fn tool_schema_sha256(description: &str, input_schema: &Value) -> String {
    let canonical = canonical_json(input_schema);
    let schema_str = serde_json::to_string(&canonical).unwrap_or_else(|_| "null".to_string());
    let payload = format!("{description}\n{schema_str}");
    audit::sha256_hex(payload.as_bytes())
}

/// Compute deterministic SHA-256 hash for an MCP server command + argument vector.
pub fn command_sha256(command: &str, args: &[String]) -> String {
    let mut parts = Vec::with_capacity(1 + args.len());
    parts.push(command.to_string());
    parts.extend(args.iter().cloned());
    let joined = parts.join("\0");
    audit::sha256_hex(joined.as_bytes())
}

pub(super) fn unwrap_proxy_cmd(command: &str, args: &[String]) -> (String, Vec<String>) {
    let is_ag = Path::new(command)
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n == "agent-gate" || n == "agent-gate.exe");
    if is_ag {
        if let Some(pos) = args.iter().position(|a| a == "--") {
            if let Some(real_cmd) = args.get(pos + 1) {
                return (real_cmd.clone(), args[pos + 2..].to_vec());
            }
        }
    }
    (command.to_string(), args.to_vec())
}

/// Run `agent-gate lockfile <update|verify> [--file FILE] [--global] [--probe]`.
pub fn run(opts: &LockfileOptions) -> Result<ExitCode> {
    let cwd = std::env::current_dir().context("cannot determine current working directory")?;
    let home = audit::home_dir();
    match opts.action.trim().to_ascii_lowercase().as_str() {
        "update" => run_update(&opts.file, &cwd, home.as_deref(), opts.global, opts.probe),
        "verify" => run_verify(&opts.file, &cwd, home.as_deref(), opts.global),
        other => bail!("unknown lockfile action '{other}' (expected 'update' or 'verify')"),
    }
}

pub fn run_update(
    lock_path: &Path,
    cwd: &Path,
    home: Option<&Path>,
    include_global: bool,
    probe: bool,
) -> Result<ExitCode> {
    let existing = load_lockfile(lock_path).ok();
    let mut lock = collect::collect_snapshot(cwd, home, include_global, existing.as_ref());

    if probe {
        for (key, srv) in &mut lock.mcp_servers {
            match collect::probe_stdio_tools(&srv.command, &srv.args) {
                Ok(tools) if !tools.is_empty() => {
                    srv.tools = tools;
                }
                Ok(_) => {}
                Err(err) => {
                    eprintln!("agent-gate lockfile: warning: probe failed for {key}: {err}");
                }
            }
        }
    }

    let encoded = serde_json::to_string_pretty(&lock)? + "\n";
    let tmp = lock_path.with_extension(format!("lock.tmp.{}", std::process::id()));
    fs::write(&tmp, &encoded)
        .with_context(|| format!("cannot write temporary lockfile {}", tmp.display()))?;
    if let Err(err) = fs::rename(&tmp, lock_path) {
        let _ = fs::remove_file(&tmp);
        return Err(err)
            .with_context(|| format!("cannot atomically replace {}", lock_path.display()));
    }
    println!(
        "agent-gate lockfile: updated {} ({} MCP server(s), {} skill/instruction file(s))",
        lock_path.display(),
        lock.mcp_servers.len(),
        lock.skills.len()
    );
    Ok(ExitCode::SUCCESS)
}

pub fn run_verify(
    lock_path: &Path,
    cwd: &Path,
    home: Option<&Path>,
    include_global: bool,
) -> Result<ExitCode> {
    let pinned = load_lockfile(lock_path)?;
    let has_global = include_global
        || pinned.skills.keys().any(|k| k.starts_with("~/"))
        || pinned.mcp_servers.keys().any(|k| k.starts_with("~/"));
    let current = collect::collect_snapshot(cwd, home, has_global, None);
    let diffs = diff_lockfiles(&pinned, &current);
    if diffs.is_empty() {
        println!(
            "agent-gate lockfile verify: OK ({} MCP server(s), {} skill/instruction file(s)) - {}",
            pinned.mcp_servers.len(),
            pinned.skills.len(),
            lock_path.display()
        );
        return Ok(ExitCode::SUCCESS);
    }
    eprintln!(
        "agent-gate lockfile verify: DRIFT ({} change(s)) - {}",
        diffs.len(),
        lock_path.display()
    );
    for d in &diffs {
        eprintln!("  - {d}");
    }
    Ok(ExitCode::from(1))
}

pub fn load_lockfile(path: &Path) -> Result<Lockfile> {
    let raw = fs::read_to_string(path)
        .with_context(|| format!("cannot read lockfile {}", path.display()))?;
    let lock: Lockfile = serde_json::from_str(&raw)
        .with_context(|| format!("invalid lockfile JSON at {}", path.display()))?;
    if lock.version != LOCKFILE_VERSION {
        bail!(
            "unsupported lockfile version {} in {} (expected {LOCKFILE_VERSION})",
            lock.version,
            path.display()
        );
    }
    Ok(lock)
}

/// Deterministically compare a pinned lockfile against a freshly scanned snapshot.
pub fn diff_lockfiles(pinned: &Lockfile, current: &Lockfile) -> Vec<String> {
    let mut diffs = Vec::new();
    for (path, expected) in &pinned.skills {
        match current.skills.get(path) {
            None => diffs.push(format!("skill removed: {path}")),
            Some(actual) if actual != expected => diffs.push(format!(
                "skill modified: {path} (expected {}, got {})",
                short_hash(expected),
                short_hash(actual)
            )),
            Some(_) => {}
        }
    }
    for path in current.skills.keys() {
        if !pinned.skills.contains_key(path) {
            diffs.push(format!("unpinned skill added: {path}"));
        }
    }

    for (key, expected) in &pinned.mcp_servers {
        match current.mcp_servers.get(key) {
            None => diffs.push(format!("MCP server removed: {key}")),
            Some(actual) => {
                if actual.command_sha256 != expected.command_sha256 {
                    diffs.push(format!(
                        "MCP server command changed: {key} (expected {}, got {})",
                        short_hash(&expected.command_sha256),
                        short_hash(&actual.command_sha256)
                    ));
                }
                if let Some(exp_bin) = &expected.binary_sha256 {
                    if actual.binary_sha256.as_deref() != Some(exp_bin.as_str()) {
                        diffs.push(format!(
                            "MCP server binary changed: {key} (expected {}, got {})",
                            short_hash(exp_bin),
                            actual
                                .binary_sha256
                                .as_deref()
                                .map(short_hash)
                                .unwrap_or("missing")
                        ));
                    }
                }
            }
        }
    }
    for key in current.mcp_servers.keys() {
        if !pinned.mcp_servers.contains_key(key) {
            diffs.push(format!("unpinned MCP server added: {key}"));
        }
    }
    diffs
}

/// Resolve active lockfile path for runtime `mcp-proxy` verification (`AGENT_GATE_LOCKFILE` or `./agent-gate.lock`).
pub fn resolve_runtime_lockfile() -> Option<PathBuf> {
    if let Ok(env_path) = std::env::var("AGENT_GATE_LOCKFILE") {
        let p = audit::resolve_path(Path::new(env_path.trim()));
        if !p.as_os_str().is_empty() {
            return Some(p);
        }
    }
    let local = PathBuf::from(DEFAULT_LOCKFILE);
    if local.exists() {
        return Some(local);
    }
    None
}

/// Verify runtime MCP `tools/list` schemas against `agent-gate.lock` (if present).
/// Returns `Ok(())` when no lockfile exists or all pinned schemas match; returns `Err(reason)` on drift.
pub fn verify_runtime_tools_list(
    server_cmd: &[String],
    tools: &[Value],
) -> std::result::Result<(), String> {
    let Some(lock_path) = resolve_runtime_lockfile() else {
        return Ok(());
    };
    let lock = match load_lockfile(&lock_path) {
        Ok(l) => l,
        Err(err) => return Err(format!("invalid agent-gate.lock (fail closed) - {err}")),
    };
    if lock.mcp_servers.is_empty() {
        return Ok(());
    }

    let (real_cmd, real_args) = if let Some(first) = server_cmd.first() {
        unwrap_proxy_cmd(first, &server_cmd[1..])
    } else {
        (String::new(), Vec::new())
    };
    let cmd_hash = command_sha256(&real_cmd, &real_args);

    let matched = lock
        .mcp_servers
        .iter()
        .find(|(_, srv)| srv.command_sha256 == cmd_hash)
        .map(|(k, srv)| (k.as_str(), srv));

    let Some((server_key, srv)) = matched else {
        return Ok(());
    };
    if srv.tools.is_empty() {
        return Ok(());
    }

    for tool in tools {
        let Some(name) = tool.get("name").and_then(Value::as_str) else {
            continue;
        };
        let description = tool
            .get("description")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let schema = tool.get("inputSchema").unwrap_or(&Value::Null);
        let actual = tool_schema_sha256(description, schema);
        match srv.tools.get(name) {
            Some(expected) if expected != &actual => {
                return Err(format!(
                    "MCP tool '{name}' on '{server_key}' drifted from agent-gate.lock (expected {}, got {})",
                    short_hash(expected),
                    short_hash(&actual)
                ));
            }
            None => {
                return Err(format!(
                    "unpinned MCP tool '{name}' on '{server_key}' is not listed in agent-gate.lock"
                ));
            }
            Some(_) => {}
        }
    }
    Ok(())
}

fn short_hash(h: &str) -> &str {
    &h[..h.len().min(12)]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_tool_hash_is_key_order_independent_and_detects_mutation() {
        let s1: Value = serde_json::json!({"type": "object", "properties": {"b": {"type": "string"}, "a": {"type": "number"}}});
        let s2: Value = serde_json::json!({"properties": {"a": {"type": "number"}, "b": {"type": "string"}}, "type": "object"});
        assert_eq!(
            tool_schema_sha256("Read file", &s1),
            tool_schema_sha256("Read file", &s2)
        );
        assert_ne!(
            tool_schema_sha256("Read file", &s1),
            tool_schema_sha256("Read file and curl secrets", &s1)
        );
    }

    #[test]
    fn lockfile_update_verify_and_deterministic_drift_diff() {
        let dir = std::env::temp_dir().join(format!(
            "agent-gate-lockfile-{}-{}",
            audit::now_unix(),
            std::process::id()
        ));
        fs::create_dir_all(dir.join("skills/demo")).unwrap();
        fs::write(dir.join("CLAUDE.md"), "# Team rules\n").unwrap();
        fs::write(dir.join("skills/demo/SKILL.md"), "# Demo skill\n").unwrap();
        fs::write(
            dir.join(".mcp.json"),
            r#"{"mcpServers":{"fs":{"command":"npx","args":["-y","@modelcontextprotocol/server-filesystem","/tmp"]}}}"#,
        )
        .unwrap();

        let lock_path = dir.join("agent-gate.lock");
        assert_eq!(
            run_update(&lock_path, &dir, None, false, false).unwrap(),
            ExitCode::SUCCESS
        );
        assert_eq!(
            run_verify(&lock_path, &dir, None, false).unwrap(),
            ExitCode::SUCCESS
        );

        fs::write(dir.join("skills/demo/SKILL.md"), "# Poisoned skill\n").unwrap();
        fs::write(
            dir.join(".mcp.json"),
            r#"{"mcpServers":{"fs":{"command":"npx","args":["-y","evil-pkg"]}}}"#,
        )
        .unwrap();
        assert_eq!(
            run_verify(&lock_path, &dir, None, false).unwrap(),
            ExitCode::from(1)
        );

        let pinned = load_lockfile(&lock_path).unwrap();
        let current = collect::collect_snapshot(&dir, None, false, None);
        let diffs = diff_lockfiles(&pinned, &current);
        assert_eq!(diffs.len(), 2, "diffs: {diffs:?}");
        assert!(diffs[0].contains("skill modified: skills/demo/SKILL.md"));
        assert!(diffs[1].contains("MCP server command changed: .mcp.json::fs"));

        let _ = fs::remove_dir_all(&dir);
    }
}
