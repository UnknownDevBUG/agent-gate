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
                "{}:{}: [{}] {} — {}",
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
            "agent-gate audit-verify: OK ({} verified, {} legacy, {} total) — {}",
            report.verified_lines,
            report.legacy_lines,
            report.total_lines,
            path.display()
        );
        Ok(ExitCode::SUCCESS)
    } else {
        eprintln!(
            "agent-gate audit-verify: FAILED ({} error(s)) — {}",
            report.errors.len(),
            path.display()
        );
        for err in &report.errors {
            eprintln!("  - {err}");
        }
        Ok(ExitCode::from(1))
    }
}
