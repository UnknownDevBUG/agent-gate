//! Windows AppContainer + Job Objects sandbox planner and entry point.
//!
//! Pure planning, dry-run rendering, command-line quoting, and Unicode environment
//! serialization compile on all operating systems so unit tests run everywhere.
//! Win32 kernel calls live in `windows_win32.rs` (`#[cfg(target_os = "windows")]`).

#![cfg_attr(not(target_os = "windows"), allow(dead_code))]

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
#[cfg(target_os = "windows")]
use std::process::ExitCode;

#[cfg(target_os = "windows")]
use anyhow::{bail, Result};

use crate::audit;

#[cfg(target_os = "windows")]
use super::SandboxOptions;
use super::{
    collect_workspace_secret_files, NetworkMode, AGENT_STATE_REL_DIRS, DENIED_HOME_REL_PATHS,
};

/// Declarative Windows AppContainer + Job Object enforcement plan.
#[derive(Debug, Clone)]
pub(super) struct WindowsSandboxPlan {
    pub cwd: PathBuf,
    pub policy_path: PathBuf,
    pub network: NetworkMode,
    pub allow_hosts: Vec<String>,
    pub allow_write_dirs: Vec<PathBuf>,
    pub deny_read_paths: Vec<PathBuf>,
    pub deny_write_paths: Vec<PathBuf>,
    pub command: Vec<String>,
}

#[cfg(target_os = "windows")]
pub(super) fn run(
    cwd: &Path,
    home: &Path,
    policy_abs: &Path,
    opts: &SandboxOptions,
    command: &[String],
) -> Result<ExitCode> {
    let allow_hosts = if !opts.allow_hosts.is_empty() {
        let normalized = crate::egress::normalize_allow_hosts(&opts.allow_hosts)?;
        if !opts.dry_run {
            bail!(
                "--allow-host kernel egress bridge currently requires macOS Seatbelt (sandbox-exec); on Windows AppContainer loopback exemptions require administrator privileges. Use --no-net for offline isolation or `agent-gate run --proxy` with `traffic.allowed_hosts`."
            );
        }
        normalized
    } else {
        Vec::new()
    };

    let net_mode = if opts.no_net || !allow_hosts.is_empty() {
        NetworkMode::NoNet
    } else {
        NetworkMode::Unrestricted
    };

    let plan = build_plan(
        cwd,
        home,
        policy_abs,
        net_mode,
        &allow_hosts,
        &opts.allow_write,
        &opts.deny_read,
        command,
    );

    if opts.dry_run {
        println!("{}", plan.format_dry_run());
        return Ok(ExitCode::SUCCESS);
    }

    super::windows_win32::exec_appcontainer(&plan)
}

/// Build the deterministic Windows AppContainer + Job Objects plan.
#[allow(clippy::too_many_arguments)]
pub(super) fn build_plan(
    cwd: &Path,
    home: &Path,
    policy_path: &Path,
    network: NetworkMode,
    allow_hosts: &[String],
    extra_allow_write: &[PathBuf],
    extra_deny_read: &[PathBuf],
    command: &[String],
) -> WindowsSandboxPlan {
    let cwd_real = normalize_win_path(cwd);
    let home_real = normalize_win_path(home);
    let policy_real = normalize_win_path(policy_path);

    let mut allow_write_dirs = vec![cwd_real.clone()];
    let audit_dir = home_real.join(".local").join("share").join("agent-gate");
    if audit_dir.exists() {
        push_unique(&mut allow_write_dirs, normalize_win_path(&audit_dir));
    }
    for rel in AGENT_STATE_REL_DIRS {
        let dir = home_real.join(rel);
        if dir.exists() {
            push_unique(&mut allow_write_dirs, normalize_win_path(&dir));
        }
    }
    for extra in extra_allow_write {
        let resolved = audit::resolve_path(extra);
        push_unique(&mut allow_write_dirs, normalize_win_path(&resolved));
    }

    let mut deny_read_paths = Vec::new();
    for rel in DENIED_HOME_REL_PATHS {
        push_unique(
            &mut deny_read_paths,
            normalize_win_path(&home_real.join(rel)),
        );
    }
    for extra in extra_deny_read {
        let resolved = audit::resolve_path(extra);
        push_unique(&mut deny_read_paths, normalize_win_path(&resolved));
    }
    let mut secret_files = Vec::new();
    collect_workspace_secret_files(&cwd_real, 0, &mut secret_files);
    for secret in secret_files {
        push_unique(&mut deny_read_paths, normalize_win_path(&secret));
    }

    let mut deny_write_paths = vec![policy_real.clone()];
    push_unique(
        &mut deny_write_paths,
        normalize_win_path(
            &home_real
                .join(".local")
                .join("share")
                .join("agent-gate")
                .join("shell-wrapper"),
        ),
    );
    for rel in crate::connectors::PROTECTED_HOOK_REL_FILES {
        push_unique(
            &mut deny_write_paths,
            normalize_win_path(&home_real.join(rel)),
        );
    }

    WindowsSandboxPlan {
        cwd: cwd_real,
        policy_path: policy_real,
        network,
        allow_hosts: allow_hosts.to_vec(),
        allow_write_dirs,
        deny_read_paths,
        deny_write_paths,
        command: command.to_vec(),
    }
}

impl WindowsSandboxPlan {
    pub(super) fn format_dry_run(&self) -> String {
        let mut lines = vec![
            "# Windows Native Kernel Sandbox (AppContainer + Job Objects)".to_string(),
            format!("cwd: {}", self.cwd.display()),
            "job_limits: KILL_ON_JOB_CLOSE | DIE_ON_UNHANDLED_EXCEPTION | NO_BREAKAWAY | UI_RESTRICTIONS"
                .to_string(),
        ];
        match self.network {
            NetworkMode::Unrestricted => {
                lines.push(
                    "network: internet+private (WinCapabilityInternetClientSid, WinCapabilityPrivateNetworkClientServerSid)"
                        .to_string(),
                );
            }
            NetworkMode::NoNet | NetworkMode::EgressPort(_) => {
                lines.push("network: blocked (0 AppContainer network capabilities)".to_string());
            }
        }
        if !self.allow_hosts.is_empty() {
            lines.push(format!("egress_allowlist: {}", self.allow_hosts.join(", ")));
        }
        for p in &self.allow_write_dirs {
            lines.push(format!("allow_write: {}", p.display()));
        }
        for p in &self.deny_read_paths {
            lines.push(format!("deny_read: {}", p.display()));
        }
        for p in &self.deny_write_paths {
            lines.push(format!("deny_write: {}", p.display()));
        }
        lines.push(format!("command: {}", quote_windows_cmdline(&self.command)));
        lines.join("\n")
    }
}

/// Strip Windows verbatim `\\?\` prefix so `cmd.exe` and child shells accept `cwd`.
pub(super) fn strip_verbatim_prefix(path: &Path) -> PathBuf {
    let raw = path.to_string_lossy();
    if let Some(unc) = raw.strip_prefix(r"\\?\UNC\") {
        PathBuf::from(format!(r"\\{unc}"))
    } else if let Some(rest) = raw.strip_prefix(r"\\?\") {
        PathBuf::from(rest)
    } else {
        path.to_path_buf()
    }
}

fn normalize_win_path(path: &Path) -> PathBuf {
    let resolved = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    strip_verbatim_prefix(&resolved)
}

fn push_unique(list: &mut Vec<PathBuf>, item: PathBuf) {
    if !list.iter().any(|existing| existing == &item) {
        list.push(item);
    }
}

/// Quote a single argument according to Windows `CommandLineToArgvW` rules.
pub(super) fn quote_windows_arg(arg: &str) -> String {
    if !arg.is_empty()
        && !arg
            .chars()
            .any(|c| matches!(c, ' ' | '\t' | '\n' | '\r' | '"'))
    {
        return arg.to_string();
    }
    let mut out = String::with_capacity(arg.len() + 2);
    out.push('"');
    let mut backslashes = 0usize;
    for ch in arg.chars() {
        if ch == '\\' {
            backslashes += 1;
        } else if ch == '"' {
            for _ in 0..(backslashes * 2 + 1) {
                out.push('\\');
            }
            out.push('"');
            backslashes = 0;
        } else {
            for _ in 0..backslashes {
                out.push('\\');
            }
            out.push(ch);
            backslashes = 0;
        }
    }
    for _ in 0..(backslashes * 2) {
        out.push('\\');
    }
    out.push('"');
    out
}

/// Format an argv slice into a single Windows `CreateProcessW` command line.
pub(super) fn quote_windows_cmdline(command: &[String]) -> String {
    command
        .iter()
        .map(|arg| quote_windows_arg(arg))
        .collect::<Vec<_>>()
        .join(" ")
}

/// Build a UTF-16 double-NUL-terminated environment block for `CREATE_UNICODE_ENVIRONMENT`.
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
pub(super) fn build_unicode_env_block(
    base: impl IntoIterator<Item = (String, String)>,
    overrides: &[(&str, String)],
) -> Vec<u16> {
    // Case-insensitive key deduplication matching Windows environment semantics.
    let mut merged: BTreeMap<String, (String, String)> = BTreeMap::new();
    for (k, v) in base {
        if k.is_empty() || k.contains('=') || k.contains('\0') || v.contains('\0') {
            continue;
        }
        merged.insert(k.to_ascii_uppercase(), (k, v));
    }
    for (k, v) in overrides {
        if k.is_empty() || k.contains('=') || k.contains('\0') || v.contains('\0') {
            continue;
        }
        merged.insert(k.to_ascii_uppercase(), ((*k).to_string(), v.clone()));
    }

    let mut block = Vec::new();
    for (_, (k, v)) in merged {
        block.extend(k.encode_utf16());
        block.push('=' as u16);
        block.extend(v.encode_utf16());
        block.push(0);
    }
    if block.is_empty() {
        block.push(0);
    }
    block.push(0);
    block
}
