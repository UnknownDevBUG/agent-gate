//! Vendor-agnostic Universal Shield (`agent-gate shield`).
//!
//! Works as a single multi-call Rust binary (`argv[0]` dispatch) symlinked under
//! `~/.local/share/agent-gate/shims/`. Human interactive terminal commands fast-path directly
//! via `exec()` (~2-4 ms, zero YAML parse), while commands launched under ANY AI agent
//! (detected via zero-spawn parent process tree) flow through the central policy engine and
//! appear live in `agent-gate tui` with zero per-vendor hardcoding.

use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::{bail, Context, Result};

use crate::catalog::DEFAULT_SHIMS;
use crate::config::{Action, Config, Mode};
use crate::policy::CompiledPolicy;
use crate::{alerts, audit, config, connectors, packs, proctree, security};

const MARKER_START: &str = "# >>> agent-gate shield >>>";
const MARKER_END: &str = "# <<< agent-gate shield <<<";
const SHIELD_ACTIVE_ENV: &str = "AGENT_GATE_SHIELD_ACTIVE";

pub fn shims_dir() -> Option<PathBuf> {
    Some(audit::home_dir()?.join(".local/share/agent-gate/shims"))
}

/// Detect whether this process was invoked via a shim symlink (e.g. `argv[0]` = `.../shims/git`).
/// Must inspect `args_os().next()` rather than `current_exe()`, because macOS resolves symlinks
/// in `current_exe()` back to `agent-gate`.
pub fn invoked_shim_name() -> Option<String> {
    let arg0 = std::env::args_os().next()?;
    let path = Path::new(&arg0);
    let raw_name = path.file_name()?.to_string_lossy();
    let name = raw_name.strip_suffix(".exe").unwrap_or(&raw_name);
    if name.eq_ignore_ascii_case("agent-gate") || name.starts_with("agent_gate") {
        return None;
    }
    let in_shims_dir = path
        .parent()
        .and_then(|p| p.file_name())
        .is_some_and(|n| n == "shims");
    if in_shims_dir || DEFAULT_SHIMS.contains(&name) {
        Some(name.to_string())
    } else {
        None
    }
}

/// Check if Universal Shield has shims installed on disk (for `status` and `tui`).
pub fn status_summary() -> (bool, usize, bool) {
    let Some(dir) = shims_dir() else {
        return (false, 0, false);
    };
    let count = fs::read_dir(&dir)
        .map(|rd| rd.filter_map(Result::ok).count())
        .unwrap_or(0);
    let in_path = std::env::var_os("PATH")
        .map(|p| std::env::split_paths(&p).any(|entry| entry == dir))
        .unwrap_or(false);
    (count > 0, count, in_path)
}

/// Fast multi-call entrypoint when invoked through a shim symlink.
pub fn dispatch(cmd_name: &str) -> ExitCode {
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    let shims = shims_dir();
    let clean_path = strip_shims_from_path(std::env::var_os("PATH"), shims.as_deref());
    let Some(real_bin) = find_real_binary(cmd_name, &clean_path) else {
        eprintln!("agent-gate shield: command not found: {cmd_name}");
        return ExitCode::from(127);
    };

    // Recursion guard: bypass exact self re-entry or IDE wrappers invoking `agent-gate ... hook`.
    if std::env::var(SHIELD_ACTIVE_ENV).is_ok_and(|v| v == cmd_name)
        || proctree::is_self_hook_shell_command(cmd_name, &args)
    {
        return exec_real(&real_bin, &args, &clean_path, None);
    }

    // Human interactive fast-path (< 0.1 ms proctree check, zero YAML parse on TTY).
    let (policy_path, is_implicit_global) = resolve_shield_policy();
    let mode = proctree::resolve_effective_shield_mode(&policy_path);
    let Some(caller) = proctree::detect_ai_caller_for_mode(mode) else {
        return exec_real(&real_bin, &args, &clean_path, None);
    };

    let started = std::time::Instant::now();
    let cfg = match load_shield_policy(&policy_path, is_implicit_global) {
        Ok(c) => c,
        Err(err) => {
            eprintln!("agent-gate shield: {err:#} (blocking: fail closed)");
            return ExitCode::from(2);
        }
    };
    let compiled = match CompiledPolicy::compile(&cfg.rules) {
        Ok(c) => c,
        Err(err) => {
            eprintln!("agent-gate shield: invalid policy rules: {err:#} (blocking: fail closed)");
            return ExitCode::from(2);
        }
    };

    let cmdline = format_command_line(cmd_name, &args);
    let mut req = security::SecurityRequest::new("shield", &caller);
    req.tool = Some(cmd_name.to_string());
    req.targets = vec![cmdline.clone()];
    let mut evaluation = security::evaluate(&cfg, &compiled, &policy_path, &req);
    let elapsed_ms = started.elapsed().as_millis() as u64;

    let record = audit::Record {
        ts: audit::now_unix(),
        action: evaluation.action.as_str().to_string(),
        mode: cfg.mode.as_str().to_string(),
        request_id: Some(req.request_id.clone()),
        source: Some("shield".to_string()),
        agent: Some(caller),
        tool: Some(cmd_name.to_string()),
        latency_ms: Some(elapsed_ms),
        rule: evaluation.rule.clone(),
        reason: evaluation.reason.clone(),
        command: Some(audit::redact(&cmdline)),
    };
    if let Err(err) = audit::append(&cfg.audit, &record) {
        eprintln!("agent-gate shield: warning: failed to write audit log: {err:#}");
        if cfg.audit.fail_closed && evaluation.action != Action::Block {
            evaluation = crate::policy::Evaluation {
                action: Action::Block,
                rule: Some("audit-fail-closed".to_string()),
                reason: Some(format!("audit log unavailable (fail closed) - {err}")),
            };
        }
    }
    alerts::notify(
        cfg.alerts.as_ref().and_then(|a| a.webhook.as_ref()),
        "shield",
        cfg.mode,
        Some(&cmdline),
        &evaluation,
    );

    if cfg.mode == Mode::Observe || evaluation.action == Action::Allow {
        return exec_real(&real_bin, &args, &clean_path, Some(cmd_name));
    }

    if evaluation.action == Action::Ask
        && crate::approve(&cfg, &cmdline, &evaluation, Some(&req.request_id))
    {
        return exec_real(&real_bin, &args, &clean_path, Some(cmd_name));
    }

    eprintln!(
        "agent-gate shield: blocked by {}",
        crate::plain_reason(&evaluation)
    );
    ExitCode::from(2)
}

/// CLI handler for `agent-gate shield <enable|disable|status> [--cmds ...]`.
pub fn run_cli(action: &str, custom_cmds: Option<&str>) -> Result<ExitCode> {
    match action.to_ascii_lowercase().as_str() {
        "enable" => enable(custom_cmds),
        "disable" => disable(),
        "status" => print_status(),
        other => {
            bail!("unknown shield action '{other}' (expected 'enable', 'disable', or 'status')")
        }
    }
}

fn enable(custom_cmds: Option<&str>) -> Result<ExitCode> {
    #[cfg(not(unix))]
    {
        let _ = custom_cmds;
        bail!("agent-gate shield requires Unix PATH symlinks (unsupported on Windows; use hooks/mcp-proxy)");
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;

        let home = audit::home_dir().context("cannot determine home directory")?;
        let dir = shims_dir().context("cannot resolve shims directory")?;
        fs::create_dir_all(&dir).with_context(|| format!("cannot create {}", dir.display()))?;

        let target_bin = resolve_target_binary(&home);
        let cmds: Vec<String> = match custom_cmds {
            Some(list) => list
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty() && !s.contains('/'))
                .collect(),
            None => DEFAULT_SHIMS.iter().map(|s| (*s).to_string()).collect(),
        };
        if cmds.is_empty() {
            bail!("no valid commands supplied for shield");
        }

        for cmd in &cmds {
            let link_path = dir.join(cmd);
            if link_path.exists() || link_path.symlink_metadata().is_ok() {
                let _ = fs::remove_file(&link_path);
            }
            symlink(&target_bin, &link_path).with_context(|| {
                format!(
                    "cannot symlink {} -> {}",
                    link_path.display(),
                    target_bin.display()
                )
            })?;
        }

        let updated_rc = install_shell_rc_blocks(&home, &dir)?;
        println!(
            "agent-gate shield: enabled ({} shims in {})",
            cmds.len(),
            dir.display()
        );
        println!("  binary:   {}", target_bin.display());
        println!("  commands: {}", cmds.join(", "));
        for rc in &updated_rc {
            println!("  rc file:  {}", rc.display());
        }
        println!("\nnext: restart your shell/IDE (or run `source ~/.zshenv`) to activate universal protection.");
        Ok(ExitCode::SUCCESS)
    }
}

fn disable() -> Result<ExitCode> {
    let home = audit::home_dir().context("cannot determine home directory")?;
    let dir = shims_dir().context("cannot resolve shims directory")?;
    if dir.exists() {
        fs::remove_dir_all(&dir).with_context(|| format!("cannot remove {}", dir.display()))?;
    }
    let cleaned = remove_shell_rc_blocks(&home)?;
    println!("agent-gate shield: disabled (removed {})", dir.display());
    for rc in &cleaned {
        println!("  cleaned: {}", rc.display());
    }
    Ok(ExitCode::SUCCESS)
}

fn print_status() -> Result<ExitCode> {
    let dir = shims_dir().context("cannot resolve shims directory")?;
    let (active, count, in_path) = status_summary();
    let (policy_path, _) = resolve_shield_policy();
    let mode = proctree::resolve_effective_shield_mode(&policy_path);
    let caller = proctree::detect_ai_caller_for_mode(mode);
    let state = if active { "enabled" } else { "disabled" };
    let path_msg = if in_path {
        "yes"
    } else {
        "no (restart shell or source ~/.zshenv)"
    };
    let who = caller
        .as_deref()
        .unwrap_or("human (fast-path pass-through)");
    println!(
        "agent-gate shield status\n\nstate:      {state}\nshims_dir:  {} ({count} shim(s))\nin_PATH:    {path_msg}\nmode:       {}\ncaller:     {who}",
        dir.display(),
        mode.as_str()
    );
    let chain = proctree::ancestry(5);
    if !chain.is_empty() {
        println!("ancestry:");
        for a in chain {
            println!("  pid={:<6} {} ({})", a.pid, a.name, a.path);
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn resolve_target_binary(home: &Path) -> PathBuf {
    let installed = home.join(".local/bin/agent-gate");
    if installed.is_file() {
        installed
    } else {
        std::env::current_exe().unwrap_or(installed)
    }
}

fn resolve_shield_policy() -> (PathBuf, bool) {
    if let Ok(env_p) = std::env::var("AGENT_GATE_POLICY") {
        let trimmed = env_p.trim();
        if !trimmed.is_empty() {
            return (audit::resolve_path(Path::new(trimmed)), false);
        }
    }
    let local = PathBuf::from("agent-gate.yaml");
    if local.exists() {
        (local, false)
    } else {
        (connectors::default_policy_path(), true)
    }
}

/// Fall back to built-in `strict` enforce pack if an outer IDE sandbox denies `~/.config`.
fn load_shield_policy(policy_path: &Path, is_implicit_global: bool) -> Result<Config> {
    match config::load(policy_path) {
        Ok(cfg) => Ok(cfg),
        Err(err)
            if is_implicit_global
                && err.chain().any(|c| {
                    c.downcast_ref::<std::io::Error>()
                        .is_some_and(|io| io.kind() == std::io::ErrorKind::PermissionDenied)
                }) =>
        {
            let rendered = packs::render("strict", "enforce")?;
            serde_yaml_ng::from_str(&rendered).context("cannot parse built-in strict fallback pack")
        }
        Err(err) => Err(err),
    }
}

fn shell_rc_targets(home: &Path) -> Vec<PathBuf> {
    // `.zshenv` covers non-login AI subshells; `.zprofile` runs after macOS `path_helper`.
    let mut targets = vec![home.join(".zshenv"), home.join(".zprofile")];
    targets.extend(
        [".bashrc", ".profile"]
            .into_iter()
            .map(|n| home.join(n))
            .filter(|p| p.exists()),
    );
    targets
}

fn render_rc_block(shims_dir: &Path) -> String {
    let dir_str = shims_dir.to_string_lossy();
    format!(
        "{MARKER_START}\n\
         case \":$PATH:\" in\n\
           *\":{dir_str}:\"*) ;;\n\
           *) export PATH=\"{dir_str}:$PATH\" ;;\n\
         esac\n\
         {MARKER_END}\n"
    )
}

fn install_shell_rc_blocks(home: &Path, shims_dir: &Path) -> Result<Vec<PathBuf>> {
    let block = render_rc_block(shims_dir);
    let mut updated = Vec::new();
    for path in shell_rc_targets(home) {
        let existing = fs::read_to_string(&path).unwrap_or_default();
        let stripped = strip_marker_block(&existing);
        let next = if stripped.is_empty() {
            block.clone()
        } else if stripped.ends_with('\n') {
            format!("{stripped}\n{block}")
        } else {
            format!("{stripped}\n\n{block}")
        };
        if next != existing {
            if path.exists() {
                let mut bak = path.as_os_str().to_os_string();
                bak.push(".agent-gate.bak");
                let _ = fs::copy(&path, bak);
            }
            fs::write(&path, next).with_context(|| format!("cannot write {}", path.display()))?;
        }
        updated.push(path);
    }
    Ok(updated)
}

fn remove_shell_rc_blocks(home: &Path) -> Result<Vec<PathBuf>> {
    let mut cleaned = Vec::new();
    for name in [".zshenv", ".zprofile", ".zshrc", ".bashrc", ".profile"] {
        let path = home.join(name);
        if !path.exists() {
            continue;
        }
        let existing = fs::read_to_string(&path).unwrap_or_default();
        if !existing.contains(MARKER_START) {
            continue;
        }
        let stripped = strip_marker_block(&existing);
        fs::write(&path, stripped).with_context(|| format!("cannot update {}", path.display()))?;
        cleaned.push(path);
    }
    Ok(cleaned)
}

fn strip_marker_block(text: &str) -> String {
    let mut out = Vec::new();
    let mut skipping = false;
    for line in text.lines() {
        if line.trim() == MARKER_START {
            skipping = true;
            continue;
        }
        if skipping {
            if line.trim() == MARKER_END {
                skipping = false;
            }
            continue;
        }
        out.push(line);
    }
    while out.last().is_some_and(|l| l.is_empty()) {
        out.pop();
    }
    if out.is_empty() {
        String::new()
    } else {
        format!("{}\n", out.join("\n"))
    }
}

pub(crate) fn strip_shims_from_path(
    raw_path: Option<OsString>,
    shims_dir: Option<&Path>,
) -> OsString {
    let Some(raw) = raw_path else {
        return OsString::new();
    };
    let filtered: Vec<PathBuf> = std::env::split_paths(&raw)
        .filter(|entry| {
            if let Some(sdir) = shims_dir {
                if entry == sdir {
                    return false;
                }
            }
            !entry.to_string_lossy().ends_with("agent-gate/shims")
        })
        .collect();
    std::env::join_paths(filtered).unwrap_or(raw)
}

fn find_real_binary(cmd_name: &str, clean_path: &OsString) -> Option<PathBuf> {
    for dir in std::env::split_paths(clean_path) {
        let candidate = dir.join(cmd_name);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

fn format_command_line(cmd_name: &str, args: &[OsString]) -> String {
    let mut parts = Vec::with_capacity(args.len() + 1);
    parts.push(cmd_name.to_string());
    for a in args {
        let s = a.to_string_lossy();
        if s.chars().any(char::is_whitespace) {
            parts.push(format!("'{}'", s.replace('\'', "'\\''")));
        } else {
            parts.push(s.into_owned());
        }
    }
    parts.join(" ")
}

#[cfg(unix)]
fn exec_real(
    real_bin: &Path,
    args: &[OsString],
    clean_path: &OsString,
    mark_cmd: Option<&str>,
) -> ExitCode {
    use std::os::unix::process::CommandExt;

    let mut cmd = std::process::Command::new(real_bin);
    cmd.args(args).env("PATH", clean_path);
    if let Some(name) = mark_cmd {
        cmd.env(SHIELD_ACTIVE_ENV, name);
    }
    let err = cmd.exec();
    eprintln!(
        "agent-gate shield: cannot exec {}: {err}",
        real_bin.display()
    );
    ExitCode::from(126)
}

#[cfg(not(unix))]
fn exec_real(
    real_bin: &Path,
    args: &[OsString],
    clean_path: &OsString,
    mark_cmd: Option<&str>,
) -> ExitCode {
    let mut cmd = std::process::Command::new(real_bin);
    cmd.args(args).env("PATH", clean_path);
    if let Some(name) = mark_cmd {
        cmd.env(SHIELD_ACTIVE_ENV, name);
    }
    match cmd.status() {
        Ok(st) => ExitCode::from(st.code().unwrap_or(1) as u8),
        Err(err) => {
            eprintln!(
                "agent-gate shield: cannot run {}: {err}",
                real_bin.display()
            );
            ExitCode::from(126)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strip_shims_removes_agent_gate_shim_entries_and_prevents_loop() {
        let sdir = PathBuf::from("/Users/dev/.local/share/agent-gate/shims");
        let joined = std::env::join_paths([
            sdir.as_path(),
            Path::new("/usr/local/bin"),
            Path::new("/usr/bin"),
        ])
        .unwrap();
        let cleaned = strip_shims_from_path(Some(joined), Some(&sdir));
        let parts: Vec<PathBuf> = std::env::split_paths(&cleaned).collect();
        assert!(!parts.contains(&sdir));
        assert_eq!(
            parts,
            vec![PathBuf::from("/usr/local/bin"), PathBuf::from("/usr/bin")]
        );
    }

    #[test]
    fn rc_marker_block_install_and_remove_is_idempotent_and_preserves_user_lines() {
        let before = "export EDITOR=zed\n# user comment\n";
        let block = render_rc_block(Path::new("/tmp/agent-gate/shims"));
        let installed = format!("{before}\n{block}");
        assert!(installed.contains(MARKER_START));
        let removed = strip_marker_block(&installed);
        assert_eq!(removed, before);
    }
}
