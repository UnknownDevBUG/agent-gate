//! macOS Seatbelt (`/usr/bin/sandbox-exec`) backend.

use std::fs;
use std::path::{Path, PathBuf};
#[cfg(target_os = "macos")]
use std::process::{Command as ProcessCommand, ExitCode};

#[cfg(target_os = "macos")]
use anyhow::{Context, Result};

use crate::audit;
#[cfg(target_os = "macos")]
use crate::shell;

#[cfg(target_os = "macos")]
use super::SandboxOptions;
use super::{NetworkMode, AGENT_STATE_REL_DIRS, DENIED_HOME_REL_PATHS};

#[cfg(target_os = "macos")]
pub(super) fn run(
    cwd: &Path,
    home: &Path,
    policy_abs: &Path,
    opts: &SandboxOptions,
    command: &[String],
) -> Result<ExitCode> {
    if !opts.allow_hosts.is_empty() {
        let normalized = crate::egress::normalize_allow_hosts(&opts.allow_hosts)?;
        if opts.dry_run {
            let profile = build_profile(
                cwd,
                home,
                policy_abs,
                NetworkMode::EgressPort(0),
                &opts.allow_write,
                &opts.deny_read,
            );
            println!(";; Egress allowlist: {}", normalized.join(", "));
            println!("{profile}");
            return Ok(ExitCode::SUCCESS);
        }
        let wrapped_agent = std::env::var("AGENT_GATE_AGENT")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| shell::wrapped_agent_name(&command[0]));
        let egress_proxy =
            crate::egress::start_ephemeral(normalized, opts.audit_path.clone(), wrapped_agent)?;
        let profile = build_profile(
            cwd,
            home,
            policy_abs,
            NetworkMode::EgressPort(egress_proxy.addr().port()),
            &opts.allow_write,
            &opts.deny_read,
        );
        let extra_env = egress_proxy.env_vars();
        let res = exec_seatbelt(&profile, policy_abs, command, &extra_env);
        egress_proxy.stop();
        return res;
    }

    let net_mode = if opts.no_net {
        NetworkMode::NoNet
    } else {
        NetworkMode::Unrestricted
    };
    let profile = build_profile(
        cwd,
        home,
        policy_abs,
        net_mode,
        &opts.allow_write,
        &opts.deny_read,
    );
    if opts.dry_run {
        println!("{profile}");
        return Ok(ExitCode::SUCCESS);
    }
    exec_seatbelt(&profile, policy_abs, command, &[])
}

/// Build a macOS Seatbelt (SBPL) profile enforcing credential read isolation,
/// workspace-bounded writes, policy tamper protection, and optional network isolation.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(super) fn build_profile(
    cwd: &Path,
    home: &Path,
    policy_path: &Path,
    net_mode: NetworkMode,
    extra_allow_write: &[PathBuf],
    extra_deny_read: &[PathBuf],
) -> String {
    let cwd_real = fs::canonicalize(cwd).unwrap_or_else(|_| cwd.to_path_buf());
    let home_real = fs::canonicalize(home).unwrap_or_else(|_| home.to_path_buf());
    let policy_real = fs::canonicalize(policy_path).unwrap_or_else(|_| policy_path.to_path_buf());

    let mut lines = vec![
        "(version 1)".to_string(),
        "(allow default)".to_string(),
        ";; Deny kernel-level reads to sensitive user credential directories.".to_string(),
    ];
    for rel in DENIED_HOME_REL_PATHS {
        let p = home_real.join(rel);
        lines.push(format!(
            "(deny file-read* (subpath \"{}\"))",
            sbpl_escape(&p)
        ));
        lines.push(format!(
            "(deny file-read* (literal \"{}\"))",
            sbpl_escape(&p)
        ));
    }
    for extra in extra_deny_read {
        let resolved = audit::resolve_path(extra);
        let real = fs::canonicalize(&resolved).unwrap_or(resolved);
        lines.push(format!(
            "(deny file-read* (subpath \"{}\"))",
            sbpl_escape(&real)
        ));
        lines.push(format!(
            "(deny file-read* (literal \"{}\"))",
            sbpl_escape(&real)
        ));
    }

    // Deny kernel-level reads to live `.env` and private key files inside `$PWD`
    // (scoped strictly to `$PWD` so system CA bundles like `/etc/ssl/cert.pem` keep working).
    let cwd_re = sbpl_regex_escape(&cwd_real);
    lines.push(
        ";; Deny kernel-level reads to workspace secret files (.env, private keys); allow templates."
            .to_string(),
    );
    lines.push(format!(
        "(deny file-read* (regex #\"^{cwd_re}/(.*/)?\\.env(\\.[^/]+)?$\"))"
    ));
    lines.push(format!(
        "(allow file-read* (regex #\"^{cwd_re}/(.*/)?\\.env\\.(example|sample|template)$\"))"
    ));
    lines.push(format!(
        "(deny file-read* (regex #\"^{cwd_re}/(.*/)?(id_(rsa|ed25519|ecdsa|dsa)|credentials\\.json|\\.npmrc|\\.pypirc|.*\\.(key|p12|pfx))$\"))"
    ));

    append_write_rules(
        &mut lines,
        cwd_real,
        &home_real,
        &policy_real,
        extra_allow_write,
    );
    append_network_rules(&mut lines, net_mode);
    lines.join("\n") + "\n"
}

#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn append_write_rules(
    lines: &mut Vec<String>,
    cwd_real: PathBuf,
    home_real: &Path,
    policy_real: &Path,
    extra_allow_write: &[PathBuf],
) {
    lines.push(
        ";; Restrict filesystem writes to workspace, temp, and agent runtime state.".to_string(),
    );
    lines.push("(deny file-write*)".to_string());
    let mut allow_dirs = vec![
        cwd_real,
        PathBuf::from("/tmp"),
        PathBuf::from("/private/tmp"),
        PathBuf::from("/private/var/folders"),
        PathBuf::from("/dev"),
        home_real.join(".local/share/agent-gate"),
        home_real.join(".cache"),
    ];
    for rel in AGENT_STATE_REL_DIRS {
        allow_dirs.push(home_real.join(rel));
    }
    for extra in extra_allow_write {
        let resolved = audit::resolve_path(extra);
        allow_dirs.push(fs::canonicalize(&resolved).unwrap_or(resolved));
    }
    for allow_dir in allow_dirs {
        lines.push(format!(
            "(allow file-write* (subpath \"{}\"))",
            sbpl_escape(&allow_dir)
        ));
    }
    if let Ok(tmpdir) = std::env::var("TMPDIR") {
        let p = PathBuf::from(tmpdir);
        let real = fs::canonicalize(&p).unwrap_or(p);
        lines.push(format!(
            "(allow file-write* (subpath \"{}\"))",
            sbpl_escape(&real)
        ));
    }

    lines.push(
        ";; Prevent modifying active policy, shell-wrapper, or agent hook configs inside sandbox."
            .to_string(),
    );
    lines.push(format!(
        "(deny file-write* (literal \"{}\"))",
        sbpl_escape(policy_real)
    ));
    let shell_wrapper = home_real.join(".local/share/agent-gate/shell-wrapper");
    lines.push(format!(
        "(deny file-write* (literal \"{}\"))",
        sbpl_escape(&shell_wrapper)
    ));
    for rel in crate::connectors::PROTECTED_HOOK_REL_FILES {
        let p = home_real.join(rel);
        lines.push(format!(
            "(deny file-write* (literal \"{}\"))",
            sbpl_escape(&p)
        ));
    }
}

#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn append_network_rules(lines: &mut Vec<String>, net_mode: NetworkMode) {
    match net_mode {
        NetworkMode::Unrestricted => {}
        NetworkMode::NoNet => {
            lines.push(
                ";; Offline mode: block outbound network connections (allow localhost remote only)."
                    .to_string(),
            );
            lines.push("(deny network-outbound)".to_string());
            lines.push("(allow network-outbound (remote ip \"localhost:*\"))".to_string());
        }
        NetworkMode::EgressPort(port) => {
            lines.push(
                ";; Domain-filtered egress mode: deny direct outbound IP/DNS; allow ONLY the local egress bridge port."
                    .to_string(),
            );
            lines.push("(deny network-outbound)".to_string());
            if port == 0 {
                lines.push(
                    "(allow network-outbound (remote ip \"localhost:<ephemeral-port>\"))"
                        .to_string(),
                );
            } else {
                lines.push(format!(
                    "(allow network-outbound (remote ip \"localhost:{port}\"))"
                ));
            }
        }
    }
}

#[cfg(target_os = "macos")]
fn exec_seatbelt(
    profile: &str,
    policy_abs: &Path,
    command: &[String],
    extra_env: &[(&'static str, String)],
) -> Result<ExitCode> {
    let wrapped_agent = std::env::var("AGENT_GATE_AGENT")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| shell::wrapped_agent_name(&command[0]));
    let mut cmd = ProcessCommand::new("/usr/bin/sandbox-exec");
    cmd.arg("-p")
        .arg(profile)
        .args(command)
        .env("AGENT_GATE_POLICY", policy_abs)
        .env("AGENT_GATE_AGENT", &wrapped_agent)
        .env("AGENT_GATE_SANDBOX", "1");
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    let status = cmd
        .status()
        .with_context(|| format!("cannot launch /usr/bin/sandbox-exec for {}", command[0]))?;
    Ok(ExitCode::from(status.code().unwrap_or(1) as u8))
}

#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn sbpl_escape(path: &Path) -> String {
    path.to_string_lossy()
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
}

#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn sbpl_regex_escape(path: &Path) -> String {
    let raw = path.to_string_lossy().replace('\\', "/");
    let mut out = String::with_capacity(raw.len());
    for ch in raw.trim_end_matches('/').chars() {
        if matches!(
            ch,
            '.' | '+' | '*' | '?' | '(' | ')' | '[' | ']' | '{' | '}' | '^' | '$' | '|' | '\\'
        ) {
            out.push('\\');
        }
        if ch == '"' {
            out.push_str("\\\"");
        } else {
            out.push(ch);
        }
    }
    out
}
