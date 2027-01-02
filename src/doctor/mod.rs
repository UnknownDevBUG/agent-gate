//! Machine-wide guardrail health audit, self-healing (`--fix`), and Agent Bill of Materials (`--bom`).

mod checks;

use checks::{
    check_audit_chain, check_hooks, check_installed_skills, check_mcp, check_mode_and_self_protect,
    check_os_lock, check_policy,
};

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::Result;
use serde::Serialize;

use crate::connectors::{ConnectorAudit, RepairOutcome};
use crate::{audit, connectors, lock, mcp_wrap};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum CheckLevel {
    Pass,
    Warn,
    Fail,
}

impl CheckLevel {
    fn as_str(self) -> &'static str {
        match self {
            CheckLevel::Pass => "PASS",
            CheckLevel::Warn => "WARN",
            CheckLevel::Fail => "FAIL",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct CheckItem {
    pub check: String,
    pub level: CheckLevel,
    pub detail: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fix: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct McpBomEntry {
    pub path: PathBuf,
    pub wrapped: usize,
    pub total_stdio: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct AgentBom {
    pub policy_path: PathBuf,
    pub mode: String,
    pub ast_enabled: bool,
    pub os_locked: bool,
    pub workspace_only: bool,
    pub rules_count: usize,
    pub connectors: Vec<ConnectorAudit>,
    pub mcp_configs: Vec<McpBomEntry>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum FixStatus {
    Fixed,
    Skipped,
    Failed,
}

impl FixStatus {
    fn as_str(self) -> &'static str {
        match self {
            FixStatus::Fixed => "FIXED",
            FixStatus::Skipped => "SKIP",
            FixStatus::Failed => "ERR",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct FixAction {
    pub target: String,
    pub status: FixStatus,
    pub detail: String,
}

#[derive(Debug, Serialize)]
pub struct DoctorReport {
    pub pass: usize,
    pub warn: usize,
    pub fail: usize,
    pub checks: Vec<CheckItem>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fixes: Option<Vec<FixAction>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bom: Option<AgentBom>,
}

pub fn run(
    policy_path: &Path,
    apply_fix: bool,
    include_bom: bool,
    json_output: bool,
) -> Result<ExitCode> {
    let fixes = if apply_fix {
        Some(apply_fixes(policy_path))
    } else {
        None
    };
    let mut report = diagnose(policy_path, include_bom)?;
    report.fixes = fixes;
    if json_output {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        print_human(&report);
    }
    let fix_failed = report
        .fixes
        .as_ref()
        .is_some_and(|list| list.iter().any(|f| f.status == FixStatus::Failed));
    if report.fail > 0 || fix_failed {
        Ok(ExitCode::from(1))
    } else {
        Ok(ExitCode::SUCCESS)
    }
}

/// Apply safe, idempotent repairs for detected IDE hooks and unwrapped stdio MCP configs.
/// Never mutates OS-locked files or user-customized policy rules.
pub fn apply_fixes(policy_path: &Path) -> Vec<FixAction> {
    let resolved = audit::resolve_path(policy_path);
    let cfg = crate::load_config(&resolved).ok();
    let mut actions = Vec::new();

    for repair in connectors::repair_connectors(&resolved, cfg.as_ref()) {
        let target = format!("hook:{} ({})", repair.name, repair.config_path.display());
        match repair.outcome {
            RepairOutcome::Fixed(detail) => actions.push(FixAction {
                target,
                status: FixStatus::Fixed,
                detail,
            }),
            RepairOutcome::SkippedLocked => actions.push(FixAction {
                target,
                status: FixStatus::Skipped,
                detail: "OS-locked: run `agent-gate unlock --all` before `doctor --fix`"
                    .to_string(),
            }),
            RepairOutcome::Failed(detail) => actions.push(FixAction {
                target,
                status: FixStatus::Failed,
                detail,
            }),
        }
    }

    if let Some(home) = audit::home_dir() {
        let cwd = std::env::current_dir().ok();
        let bin = connectors::resolve_bin_for_json();
        let policy_str = resolved.to_string_lossy().into_owned();
        for summary in mcp_wrap::discover_summaries(&home, cwd.as_deref()) {
            if summary.total_stdio <= summary.wrapped {
                continue;
            }
            let path = summary.path;
            let target = format!("mcp:{}", path.display());
            if lock::is_locked(&path) {
                actions.push(FixAction {
                    target,
                    status: FixStatus::Skipped,
                    detail: "OS-locked: unlock file before `doctor --fix`".to_string(),
                });
                continue;
            }
            match mcp_wrap::wrap_file(&path, &bin, &policy_str) {
                Ok(n) if n > 0 => actions.push(FixAction {
                    target,
                    status: FixStatus::Fixed,
                    detail: format!("wrapped {n} unwrapped stdio MCP server(s)"),
                }),
                Ok(_) => {}
                Err(err) => actions.push(FixAction {
                    target,
                    status: FixStatus::Failed,
                    detail: format!("{err:#}"),
                }),
            }
        }
    }

    actions
}

pub fn diagnose(policy_path: &Path, include_bom: bool) -> Result<DoctorReport> {
    let resolved = audit::resolve_path(policy_path);
    let home = audit::home_dir();
    let cwd = std::env::current_dir().ok();
    let mut checks = Vec::new();

    let cfg = check_policy(&resolved, &mut checks);
    if let Some(ref c) = cfg {
        check_mode_and_self_protect(c, &mut checks);
    }

    let locked = lock::is_locked(&resolved);
    if resolved.exists() {
        checks.push(check_os_lock(&resolved, locked));
    }

    let conn_audits = connectors::audit_connectors(cfg.as_ref());
    checks.push(check_hooks(&conn_audits));

    let mcp_configs = check_mcp(home.as_deref(), cwd.as_deref(), &mut checks);
    if let Some(ref h) = home {
        checks.push(check_installed_skills(h, cwd.as_deref()));
    }
    checks.push(check_audit_chain(cfg.as_ref()));
    if let Some((detail, fix)) = crate::proctree::binary_shadow_warning() {
        checks.push(CheckItem {
            check: "binary-shadow".into(),
            level: CheckLevel::Warn,
            detail,
            fix: Some(fix),
        });
    }

    let pass = checks
        .iter()
        .filter(|c| c.level == CheckLevel::Pass)
        .count();
    let warn = checks
        .iter()
        .filter(|c| c.level == CheckLevel::Warn)
        .count();
    let fail = checks
        .iter()
        .filter(|c| c.level == CheckLevel::Fail)
        .count();

    let bom = include_bom.then(|| AgentBom {
        policy_path: resolved,
        mode: cfg
            .as_ref()
            .map(|c| c.mode.as_str().to_string())
            .unwrap_or_else(|| "missing".to_string()),
        ast_enabled: cfg!(feature = "ast"),
        os_locked: locked,
        workspace_only: cfg.as_ref().is_some_and(|c| c.workspace_only),
        rules_count: cfg.as_ref().map(|c| c.rules.len()).unwrap_or(0),
        connectors: conn_audits,
        mcp_configs,
    });

    Ok(DoctorReport {
        pass,
        warn,
        fail,
        checks,
        fixes: None,
        bom,
    })
}

fn print_human(report: &DoctorReport) {
    println!("agent-gate doctor (v{})\n", env!("CARGO_PKG_VERSION"));
    if let Some(ref fixes) = report.fixes {
        if fixes.is_empty() {
            println!("fixes: none needed (hooks and MCP configs are up to date)\n");
        } else {
            println!("fixes:");
            for f in fixes {
                println!("  [{:<5}] {}: {}", f.status.as_str(), f.target, f.detail);
            }
            println!();
        }
    }
    for item in &report.checks {
        println!(
            "[{:<4}] {:<13} {}",
            item.level.as_str(),
            item.check,
            item.detail
        );
        if let Some(fix) = item.fix.as_deref() {
            println!("       fix: {fix}");
        }
    }
    println!(
        "\nsummary: {} pass, {} warn, {} fail",
        report.pass, report.warn, report.fail
    );

    if let Some(ref bom) = report.bom {
        println!("\nAgent Bill of Materials (AIBOM)");
        println!(
            "  policy: {} (mode={}, ast={}, locked={}, workspace_only={}, rules={})",
            bom.policy_path.display(),
            bom.mode,
            if bom.ast_enabled { "on" } else { "off" },
            if bom.os_locked { "yes" } else { "no" },
            if bom.workspace_only { "yes" } else { "no" },
            bom.rules_count
        );
        println!("  agents:");
        for c in &bom.connectors {
            let st = match (c.detected, c.hooked, c.post_hooked) {
                (false, _, _) => "absent",
                (true, true, true) => "hooked (pre+post)",
                (true, true, false) => "hooked (pre)",
                (true, false, _) => "unhooked",
            };
            println!(
                "    - {:<12} {:<18} {}",
                c.name,
                st,
                c.config_path.display()
            );
        }
        println!("  mcp configs:");
        if bom.mcp_configs.is_empty() {
            println!("    - (none discovered)");
        } else {
            for m in &bom.mcp_configs {
                println!(
                    "    - {} ({}/{} stdio wrapped)",
                    m.path.display(),
                    m.wrapped,
                    m.total_stdio
                );
            }
        }
    }
}
