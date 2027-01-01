//! CLI command handlers for scan, logs, audit-verify, show-config, and tui launch.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::{bail, Context, Result};
use serde_json::Value;

use crate::config::Config;
use crate::{audit, load_config, scan, tui};

fn print_findings(findings: &[scan::Finding], label: &str, json: bool) -> Result<ExitCode> {
    if json {
        println!("{}", serde_json::to_string_pretty(findings)?);
    } else if findings.is_empty() {
        println!("agent-gate: no findings in {label}");
    } else {
        for finding in findings {
            println!(
                "{}:{}: [{}] {}: {}",
                finding.file.display(),
                finding.line,
                finding.severity,
                finding.rule,
                finding.message
            );
        }
        println!("agent-gate: {} finding(s)", findings.len());
    }
    if findings.is_empty() {
        Ok(ExitCode::SUCCESS)
    } else {
        Ok(ExitCode::from(1))
    }
}

pub(crate) fn run_scan(path: &Path, json: bool) -> Result<ExitCode> {
    if !path.exists() {
        bail!("scan path does not exist: {}", path.display());
    }
    let findings = scan::scan_path(path)?;
    print_findings(&findings, &path.display().to_string(), json)
}

pub(crate) fn run_scan_installed(json: bool) -> Result<ExitCode> {
    let home = audit::home_dir().context("cannot determine home directory")?;
    let cwd = std::env::current_dir().ok();
    let (targets, findings) = scan::scan_installed(&home, cwd.as_deref())?;
    if !json {
        println!(
            "agent-gate: scanned {} installed agent location(s)",
            targets.len()
        );
    }
    print_findings(&findings, "installed agent configs/skills", json)
}

pub(crate) fn run_scan_repo(path: &Path, json: bool) -> Result<ExitCode> {
    if !path.is_dir() {
        bail!("repository path is not a directory: {}", path.display());
    }
    let (checked, findings) = scan::scan_repo(path)?;
    if !json {
        println!(
            "agent-gate: inspected {checked} repo trust surface(s) in {}",
            path.display()
        );
    }
    print_findings(&findings, &path.display().to_string(), json)
}

pub(crate) fn run_logs(
    policy_path: &Path,
    limit: usize,
    file: Option<PathBuf>,
    action_filter: Option<&str>,
    json: bool,
) -> Result<ExitCode> {
    let config = load_config(policy_path).unwrap_or_default();
    let path = match file {
        Some(path) => audit::resolve_path(&path),
        None => audit::resolve_path(&config.audit.path),
    };
    let all_lines = audit::tail(&path, usize::MAX)?;
    let filtered: Vec<String> = all_lines
        .into_iter()
        .filter(|line| match action_filter {
            None => true,
            Some(want) => serde_json::from_str::<Value>(line)
                .ok()
                .and_then(|v| {
                    v.get("action")
                        .and_then(Value::as_str)
                        .map(|a| a.eq_ignore_ascii_case(want))
                })
                .unwrap_or(false),
        })
        .collect();
    let start = filtered.len().saturating_sub(limit);
    let lines = &filtered[start..];
    if lines.is_empty() {
        println!("agent-gate: no audit entries at {}", path.display());
        return Ok(ExitCode::SUCCESS);
    }
    for line in lines {
        if json {
            println!("{line}");
            continue;
        }
        match serde_json::from_str::<Value>(line) {
            Ok(value) => {
                let ts = value.get("ts").and_then(Value::as_u64).unwrap_or(0);
                let action = value.get("action").and_then(Value::as_str).unwrap_or("?");
                let rule = value.get("rule").and_then(Value::as_str).unwrap_or("-");
                let command = value.get("command").and_then(Value::as_str).unwrap_or("-");
                println!("{} {:<5} [{rule}] {command}", audit::format_ts(ts), action);
            }
            Err(_) => println!("{line}"),
        }
    }
    Ok(ExitCode::SUCCESS)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenWindow {
    All,
    Hour1,
    Day1,
    Day7,
}

impl TokenWindow {
    pub fn label(self) -> &'static str {
        match self {
            TokenWindow::All => "all",
            TokenWindow::Hour1 => "1h",
            TokenWindow::Day1 => "24h",
            TokenWindow::Day7 => "7d",
        }
    }

    pub fn next(self) -> Self {
        match self {
            TokenWindow::All => TokenWindow::Hour1,
            TokenWindow::Hour1 => TokenWindow::Day1,
            TokenWindow::Day1 => TokenWindow::Day7,
            TokenWindow::Day7 => TokenWindow::All,
        }
    }

    pub fn cutoff(self, now: u64) -> Option<u64> {
        match self {
            TokenWindow::All => None,
            TokenWindow::Hour1 => Some(now.saturating_sub(3_600)),
            TokenWindow::Day1 => Some(now.saturating_sub(86_400)),
            TokenWindow::Day7 => Some(now.saturating_sub(7 * 86_400)),
        }
    }
}

pub(crate) fn run_tui(policy_path: &Path, initial_tab: &str) -> Result<ExitCode> {
    let config = load_config(policy_path).ok();
    let audit_path = audit::resolve_path(
        &config
            .as_ref()
            .map(|c| c.audit.path.clone())
            .unwrap_or_else(|| Config::default().audit.path),
    );
    tui::run(policy_path, &audit_path, config, initial_tab)?;
    Ok(ExitCode::SUCCESS)
}

pub(crate) fn run_show_config(policy_path: &Path, json: bool) -> Result<ExitCode> {
    let config = load_config(policy_path)?;
    if json {
        println!("{}", serde_json::to_string_pretty(&config)?);
    } else {
        print!("{}", serde_yaml_ng::to_string(&config)?);
    }
    Ok(ExitCode::SUCCESS)
}

pub(crate) fn run_audit_verify(
    policy_path: &Path,
    file_override: Option<PathBuf>,
) -> Result<ExitCode> {
    let path = match file_override {
        Some(f) => audit::resolve_path(&f),
        None => {
            let cfg = load_config(policy_path).unwrap_or_default();
            audit::resolve_path(&cfg.audit.path)
        }
    };
    let report = audit::verify_chain(&path)?;
    if report.is_ok() {
        println!(
            "agent-gate audit-verify: OK ({} verified, {} legacy, {} total) - {}",
            report.verified_lines,
            report.legacy_lines,
            report.total_lines,
            path.display()
        );
        Ok(ExitCode::SUCCESS)
    } else {
        eprintln!(
            "agent-gate audit-verify: FAILED ({} error(s)) - {}",
            report.errors.len(),
            path.display()
        );
        for err in &report.errors {
            eprintln!("  - {err}");
        }
        Ok(ExitCode::from(1))
    }
}

/// Inspect or update the 4-tier Autonomy Dial (`l0`-`l3`) in `agent-gate.yaml` (lock-safe).
pub fn run_autonomy(policy_path: &Path, level: Option<&str>) -> Result<ExitCode> {
    let resolved = audit::resolve_path(policy_path);
    let cfg = crate::load_config(&resolved)?;
    let Some(raw) = level.filter(|s| !s.eq_ignore_ascii_case("status")) else {
        println!(
            "autonomy: {} ({})\npolicy:   {}",
            cfg.autonomy.as_str(),
            cfg.autonomy.description(),
            resolved.display()
        );
        return Ok(ExitCode::SUCCESS);
    };
    let Some(target) = crate::security::AutonomyLevel::parse_str(raw) else {
        anyhow::bail!("unknown autonomy level '{raw}' (expected l0, l1, l2, l3, or status)");
    };
    crate::lock::with_human_lock_safe(&resolved, "changing autonomy", true, || {
        write_autonomy_level(&resolved, target)
    })?;
    println!(
        "agent-gate: autonomy set to {} ({}) in {}",
        target.as_str(),
        target.description(),
        resolved.display()
    );
    Ok(ExitCode::SUCCESS)
}

fn write_autonomy_level(resolved: &Path, target: crate::security::AutonomyLevel) -> Result<()> {
    let content = std::fs::read_to_string(resolved)
        .with_context(|| format!("cannot read {}", resolved.display()))?;
    let mut replaced = false;
    let mut lines: Vec<String> = Vec::new();
    for line in content.lines() {
        let trimmed = line.trim_start();
        if !replaced && trimmed.starts_with("autonomy:") && line.len() == trimmed.len() {
            lines.push(format!("autonomy: {}", target.as_str()));
            replaced = true;
        } else {
            lines.push(line.to_string());
        }
    }
    if !replaced {
        let insert_at = lines
            .iter()
            .position(|l| l.starts_with("mode:"))
            .map(|i| i + 1)
            .unwrap_or(0);
        lines.insert(insert_at, format!("autonomy: {}", target.as_str()));
    }
    let mut out = lines.join("\n");
    if content.ends_with('\n') {
        out.push('\n');
    }
    crate::config_allow::atomic_write_policy(resolved, &out)?;
    Ok(())
}

/// Restore default Unix SIGPIPE behavior so piping into `head`/`jq` exits cleanly without panic.
#[cfg(unix)]
pub fn reset_sigpipe() {
    const SIGPIPE: i32 = 13;
    const SIG_DFL: usize = 0;
    extern "C" {
        fn signal(sig: i32, handler: usize) -> usize;
    }
    unsafe {
        let _ = signal(SIGPIPE, SIG_DFL);
    }
}

#[cfg(not(unix))]
pub fn reset_sigpipe() {}

pub fn evaluate_command(
    config: &crate::config::Config,
    compiled: &crate::policy::CompiledPolicy,
    policy_path: &Path,
    command: &str,
    tool_name: Option<&str>,
) -> crate::policy::Evaluation {
    let mut req = crate::security::SecurityRequest::new("eval", "cli");
    req.tool = tool_name.map(str::to_string);
    req.command = Some(command.to_string());
    req.targets = vec![command.to_string()];
    crate::security::evaluate(config, compiled, policy_path, &req)
}

pub fn run_proxy_cmd(
    policy_path: &Path,
    host: String,
    port: u16,
    upstream: Option<String>,
    agent: Option<String>,
) -> Result<ExitCode> {
    let cfg = crate::load_config(policy_path).unwrap_or_default();
    crate::proxy::run(
        policy_path,
        &cfg,
        crate::proxy::ProxyOptions {
            host,
            port,
            upstream,
            agent,
            broker: None,
        },
    )?;
    Ok(ExitCode::SUCCESS)
}

pub fn run_sandbox_cmd(
    policy_path: &Path,
    no_net: bool,
    allow_host: Vec<String>,
    allow_write: Vec<PathBuf>,
    dry_run: bool,
    command: &[String],
) -> Result<ExitCode> {
    let cfg = if policy_path.exists() {
        crate::load_config(policy_path)?
    } else {
        crate::config::Config::default()
    };
    let mut allow_hosts = if no_net {
        Vec::new()
    } else {
        cfg.sandbox.allow_hosts
    };
    allow_hosts.extend(allow_host);
    crate::sandbox::run(
        policy_path,
        &crate::sandbox::SandboxOptions {
            no_net,
            dry_run,
            allow_write,
            deny_read: cfg.sandbox.deny_read,
            allow_hosts,
            audit_path: cfg.audit.path,
        },
        command,
    )
}
