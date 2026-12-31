//! Linux Bubblewrap (`bwrap`) backend.

use std::fs;
use std::path::{Path, PathBuf};
#[cfg(target_os = "linux")]
use std::process::{Command as ProcessCommand, ExitCode};

#[cfg(target_os = "linux")]
use anyhow::{bail, Context, Result};

use crate::audit;
#[cfg(target_os = "linux")]
use crate::shell;

#[cfg(target_os = "linux")]
use super::SandboxOptions;
use super::{AGENT_STATE_REL_DIRS, DENIED_HOME_REL_PATHS};

#[cfg(target_os = "linux")]
pub(super) fn run(
    cwd: &Path,
    home: &Path,
    policy_abs: &Path,
    opts: &SandboxOptions,
    command: &[String],
) -> Result<ExitCode> {
    if !opts.allow_hosts.is_empty() {
        let _ = crate::egress::normalize_allow_hosts(&opts.allow_hosts)?;
        if !opts.dry_run {
            bail!(
                "--allow-host kernel egress bridge currently requires macOS Seatbelt (sandbox-exec); on Linux bwrap --unshare-net isolates loopback. Use --no-net for offline isolation or `agent-gate run --proxy` with `traffic.allowed_hosts`."
            );
        }
    }
    let args = build_bwrap_args(
        cwd,
        home,
        policy_abs,
        opts.no_net || !opts.allow_hosts.is_empty(),
        &opts.allow_write,
        &opts.deny_read,
        command,
    );
    if opts.dry_run {
        println!("bwrap {}", args.join(" "));
        return Ok(ExitCode::SUCCESS);
    }
    exec_bwrap(&args, policy_abs, command)
}

/// Build `bwrap` (Bubblewrap) arguments for Linux OS-level sandboxing.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(super) fn build_bwrap_args(
    cwd: &Path,
    home: &Path,
    policy_path: &Path,
    no_net: bool,
    extra_allow_write: &[PathBuf],
    extra_deny_read: &[PathBuf],
    command: &[String],
) -> Vec<String> {
    let mut args = vec![
        "--die-with-parent".to_string(),
        "--ro-bind".to_string(),
        "/".to_string(),
        "/".to_string(),
        "--dev".to_string(),
        "/dev".to_string(),
        "--proc".to_string(),
        "/proc".to_string(),
        "--tmpfs".to_string(),
        "/tmp".to_string(),
        "--bind".to_string(),
        cwd.to_string_lossy().into_owned(),
        cwd.to_string_lossy().into_owned(),
    ];
    let audit_dir = home.join(".local/share/agent-gate");
    if audit_dir.exists() {
        let s = audit_dir.to_string_lossy().into_owned();
        args.extend(["--bind".to_string(), s.clone(), s]);
    }
    for rel in AGENT_STATE_REL_DIRS {
        let dir = home.join(rel);
        if dir.exists() {
            let s = dir.to_string_lossy().into_owned();
            args.extend(["--bind".to_string(), s.clone(), s]);
        }
    }
    for extra in extra_allow_write {
        let resolved = audit::resolve_path(extra);
        if resolved.exists() {
            let s = resolved.to_string_lossy().into_owned();
            args.extend(["--bind".to_string(), s.clone(), s]);
        }
    }
    for rel in DENIED_HOME_REL_PATHS {
        mask_bwrap_path(&mut args, &home.join(rel));
    }
    for extra in extra_deny_read {
        let resolved = audit::resolve_path(extra);
        mask_bwrap_path(&mut args, &resolved);
    }
    let mut secret_files = Vec::new();
    collect_workspace_secret_files(cwd, 0, &mut secret_files);
    for p in secret_files {
        mask_bwrap_path(&mut args, &p);
    }
    if policy_path.exists() {
        let p = policy_path.to_string_lossy().into_owned();
        args.extend(["--ro-bind".to_string(), p.clone(), p]);
    }
    let shell_wrapper = home.join(".local/share/agent-gate/shell-wrapper");
    if shell_wrapper.exists() {
        let s = shell_wrapper.to_string_lossy().into_owned();
        args.extend(["--ro-bind".to_string(), s.clone(), s]);
    }
    for rel in crate::connectors::PROTECTED_HOOK_REL_FILES {
        let p = home.join(rel);
        if p.exists() {
            let s = p.to_string_lossy().into_owned();
            args.extend(["--ro-bind".to_string(), s.clone(), s]);
        }
    }
    if no_net {
        args.push("--unshare-net".to_string());
    }
    args.push("--".to_string());
    args.extend(command.iter().cloned());
    args
}

#[cfg(target_os = "linux")]
fn exec_bwrap(args: &[String], policy_abs: &Path, command: &[String]) -> Result<ExitCode> {
    let wrapped_agent = std::env::var("AGENT_GATE_AGENT")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| shell::wrapped_agent_name(&command[0]));
    let status = ProcessCommand::new("bwrap")
        .args(args)
        .env("AGENT_GATE_POLICY", policy_abs)
        .env("AGENT_GATE_AGENT", &wrapped_agent)
        .env("AGENT_GATE_SANDBOX", "1")
        .status()
        .context("cannot launch `bwrap` (install bubblewrap, e.g. `apt install bubblewrap`)")?;
    Ok(ExitCode::from(status.code().unwrap_or(1) as u8))
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn collect_workspace_secret_files(dir: &Path, depth: usize, out: &mut Vec<PathBuf>) {
    const MAX_DEPTH: usize = 8;
    const MAX_SECRET_FILES: usize = 256;
    const SKIP_DIRS: &[&str] = &[
        ".git",
        "node_modules",
        "target",
        "vendor",
        ".venv",
        "venv",
        "dist",
        "build",
    ];
    if depth > MAX_DEPTH || out.len() >= MAX_SECRET_FILES {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut sorted: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
    sorted.sort();
    for p in sorted {
        if out.len() >= MAX_SECRET_FILES {
            break;
        }
        let Ok(meta) = fs::symlink_metadata(&p) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            if is_workspace_secret_file(&p) {
                out.push(p);
            }
            continue;
        }
        if meta.is_dir() {
            let name = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
            if !SKIP_DIRS.contains(&name) {
                collect_workspace_secret_files(&p, depth + 1, out);
            }
        } else if meta.is_file() && is_workspace_secret_file(&p) {
            out.push(p);
        }
    }
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn mask_bwrap_path(args: &mut Vec<String>, p: &Path) {
    if p.is_dir() {
        args.extend(["--tmpfs".to_string(), p.to_string_lossy().into_owned()]);
    } else if p.exists() {
        args.extend([
            "--ro-bind".to_string(),
            "/dev/null".to_string(),
            p.to_string_lossy().into_owned(),
        ]);
    }
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn is_workspace_secret_file(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
        return false;
    };
    let lower = name.to_ascii_lowercase();
    if lower == ".env" || lower.starts_with(".env.") {
        return !matches!(
            lower.as_str(),
            ".env.example" | ".env.sample" | ".env.template"
        );
    }
    matches!(
        lower.as_str(),
        "id_rsa" | "id_ed25519" | "id_ecdsa" | "id_dsa" | "credentials.json" | ".npmrc" | ".pypirc"
    ) || lower.ends_with(".key")
        || lower.ends_with(".p12")
        || lower.ends_with(".pfx")
}
