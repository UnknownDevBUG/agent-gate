//! Machine-wide guardrail health audit, self-healing (`--fix`), and Agent Bill of Materials (`--bom`).

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::Result;
use serde::Serialize;

use crate::config::{Config, Mode};
use crate::connectors::{ConnectorAudit, RepairOutcome};
use crate::policy::CompiledPolicy;
use crate::scan::Severity;
use crate::{audit, connectors, lock, mcp_wrap, policy, scan};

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
                detail: "OS-locked — run `agent-gate unlock --all` before `doctor --fix`"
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
        for path in mcp_wrap::discover_configs(&home, cwd.as_deref()) {
            let Some(summary) = mcp_wrap::inspect_file(&path) else {
                continue;
            };
            if summary.total_stdio <= summary.wrapped {
                continue;
            }
            let target = format!("mcp:{}", path.display());
            if lock::is_locked(&path) {
                actions.push(FixAction {
                    target,
                    status: FixStatus::Skipped,
                    detail: "OS-locked — unlock file before `doctor --fix`".to_string(),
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

/// Detect older pre-v1.4 starter packs missing newer secret/rm hardening rules without editing YAML.
fn check_pack_staleness(cfg: &Config) -> Option<String> {
    if cfg.rules.is_empty() {
        return None;
    }
    let mut missing = Vec::new();
    if let Some(rm_rule) = cfg.rules.iter().find(|r| r.name == "block-destructive-rm") {
        if !rm_rule.pattern.contains("$HOME") && !rm_rule.pattern.contains("f[a-z]*r") {
            missing.push("block-destructive-rm ($HOME / -fr hardening)");
        }
    }
    let has_env_guard = cfg
        .rules
        .iter()
        .any(|r| r.name == "block-read-env" || r.name == "block-shell-read-env");
    if !has_env_guard {
        missing.push("live .env read protection");
    }
    if missing.is_empty() {
        None
    } else {
        Some(format!(
            "policy rules look older than v{} (missing: {})",
            env!("CARGO_PKG_VERSION"),
            missing.join(", ")
        ))
    }
}

pub fn diagnose(policy_path: &Path, include_bom: bool) -> Result<DoctorReport> {
    let resolved = audit::resolve_path(policy_path);
    let home = audit::home_dir();
    let cwd = std::env::current_dir().ok();
    let mut checks = Vec::new();

    // 1. Policy load, schema v1 lint, extends resolution, regex compile, and rule lint
    let cfg: Option<Config> = match crate::load_config(&resolved) {
        Ok(c) => match CompiledPolicy::compile(&c.rules) {
            Ok(_) => {
                let mut lints = crate::config::lint_schema(&resolved).unwrap_or_default();
                lints.extend(policy::lint_rules(&c.rules));
                if lints.is_empty() {
                    checks.push(CheckItem {
                        check: "policy".to_string(),
                        level: CheckLevel::Pass,
                        detail: format!(
                            "{} ({} rules compiled)",
                            resolved.display(),
                            c.rules.len()
                        ),
                        fix: None,
                    });
                } else {
                    checks.push(CheckItem {
                        check: "policy".to_string(),
                        level: CheckLevel::Warn,
                        detail: format!("{} lint warning(s): {}", lints.len(), lints[0]),
                        fix: Some("agent-gate check".to_string()),
                    });
                }
                Some(c)
            }
            Err(err) => {
                checks.push(CheckItem {
                    check: "policy".to_string(),
                    level: CheckLevel::Fail,
                    detail: format!("regex error: {err:#}"),
                    fix: Some("agent-gate check".to_string()),
                });
                None
            }
        },
        Err(err) => {
            checks.push(CheckItem {
                check: "policy".to_string(),
                level: CheckLevel::Fail,
                detail: format!("cannot load {}: {err:#}", resolved.display()),
                fix: Some("agent-gate setup --pack strict --mcp".to_string()),
            });
            None
        }
    };

    // 2. Active enforcement mode
    if let Some(ref c) = cfg {
        if c.mode == Mode::Enforce {
            checks.push(CheckItem {
                check: "mode".to_string(),
                level: CheckLevel::Pass,
                detail: "enforce (blocking enabled)".to_string(),
                fix: None,
            });
        } else {
            checks.push(CheckItem {
                check: "mode".to_string(),
                level: CheckLevel::Warn,
                detail: "observe (logging only — dangerous commands are NOT blocked)".to_string(),
                fix: Some("agent-gate mode enforce".to_string()),
            });
        }

        // 3. Self-protection
        checks.push(if c.self_protect {
            CheckItem {
                check: "self-protect".to_string(),
                level: CheckLevel::Pass,
                detail: "enabled (policy, hooks, unhook/unlock guarded)".to_string(),
                fix: None,
            }
        } else {
            CheckItem {
                check: "self-protect".to_string(),
                level: CheckLevel::Fail,
                detail: "disabled — agent can tamper with policy or unhook itself".to_string(),
                fix: Some("Set `self_protect: true` in agent-gate.yaml".to_string()),
            }
        });

        // 3b. Policy pack staleness check (advisory only; never overwrites user rules)
        if let Some(stale) = check_pack_staleness(c) {
            checks.push(CheckItem {
                check: "policy-pack".to_string(),
                level: CheckLevel::Warn,
                detail: stale,
                fix: Some(
                    "Compare with `agent-gate init --pack strict --output agent-gate.new.yaml`"
                        .to_string(),
                ),
            });
        }
    }

    // 4. OS policy lock
    let locked = lock::is_locked(&resolved);
    if resolved.exists() {
        checks.push(if locked {
            CheckItem {
                check: "os-lock".to_string(),
                level: CheckLevel::Pass,
                detail: format!("{} is OS-locked (read-only)", resolved.display()),
                fix: None,
            }
        } else {
            CheckItem {
                check: "os-lock".to_string(),
                level: CheckLevel::Warn,
                detail: format!("{} is writable by user processes", resolved.display()),
                fix: Some("agent-gate lock".to_string()),
            }
        });
    }

    // 5. Connector hook integrity
    let conn_audits = connectors::audit_connectors(cfg.as_ref());
    let detected: Vec<&ConnectorAudit> = conn_audits.iter().filter(|c| c.detected).collect();
    let unhooked: Vec<&str> = detected
        .iter()
        .filter(|c| !c.hooked)
        .map(|c| c.name.as_str())
        .collect();
    let broken_bin: Vec<&str> = detected
        .iter()
        .filter(|c| c.hooked && !c.binary_ok)
        .map(|c| c.name.as_str())
        .collect();
    if !broken_bin.is_empty() {
        checks.push(CheckItem {
            check: "hooks".to_string(),
            level: CheckLevel::Fail,
            detail: format!(
                "broken agent-gate binary path in hook config: {}",
                broken_bin.join(", ")
            ),
            fix: Some("agent-gate unhook && agent-gate setup --mcp".to_string()),
        });
    } else if !unhooked.is_empty() {
        checks.push(CheckItem {
            check: "hooks".to_string(),
            level: CheckLevel::Warn,
            detail: format!(
                "detected agent(s) missing hooks (possibly overwritten by IDE update): {}",
                unhooked.join(", ")
            ),
            fix: Some("agent-gate setup --mcp".to_string()),
        });
    } else {
        let hooked_n = detected.iter().filter(|c| c.hooked).count();
        checks.push(CheckItem {
            check: "hooks".to_string(),
            level: CheckLevel::Pass,
            detail: format!(
                "{hooked_n}/{} detected agent(s) hooked and verified",
                detected.len()
            ),
            fix: None,
        });
    }

    // 6. Universal MCP coverage
    let mut mcp_configs = Vec::new();
    let mut mcp_wrapped = 0usize;
    let mut mcp_total = 0usize;
    if let Some(ref h) = home {
        for p in mcp_wrap::discover_configs(h, cwd.as_deref()) {
            if let Some(s) = mcp_wrap::inspect_file(&p) {
                mcp_wrapped += s.wrapped;
                mcp_total += s.total_stdio;
                mcp_configs.push(McpBomEntry {
                    path: s.path,
                    wrapped: s.wrapped,
                    total_stdio: s.total_stdio,
                });
            }
        }
    }
    if mcp_total > mcp_wrapped {
        checks.push(CheckItem {
            check: "mcp".to_string(),
            level: CheckLevel::Warn,
            detail: format!(
                "{}/{} stdio MCP server(s) wrapped ({} unwrapped)",
                mcp_wrapped,
                mcp_total,
                mcp_total - mcp_wrapped
            ),
            fix: Some("agent-gate mcp-wrap".to_string()),
        });
    } else {
        checks.push(CheckItem {
            check: "mcp".to_string(),
            level: CheckLevel::Pass,
            detail: format!("{mcp_wrapped}/{mcp_total} stdio MCP server(s) protected"),
            fix: None,
        });
    }

    // 7. Installed skills & MCP security scan
    if let Some(ref h) = home {
        match scan::scan_installed(h, cwd.as_deref()) {
            Ok((targets, findings)) => {
                let high = findings
                    .iter()
                    .filter(|f| f.severity == Severity::High)
                    .count();
                let med = findings.len().saturating_sub(high);
                if high > 0 {
                    checks.push(CheckItem {
                        check: "skills-scan".to_string(),
                        level: CheckLevel::Fail,
                        detail: format!(
                            "{high} high, {med} medium finding(s) across {} installed location(s)",
                            targets.len()
                        ),
                        fix: Some("agent-gate scan-installed".to_string()),
                    });
                } else if med > 0 {
                    checks.push(CheckItem {
                        check: "skills-scan".to_string(),
                        level: CheckLevel::Warn,
                        detail: format!(
                            "{med} medium finding(s) across {} installed location(s)",
                            targets.len()
                        ),
                        fix: Some("agent-gate scan-installed".to_string()),
                    });
                } else {
                    checks.push(CheckItem {
                        check: "skills-scan".to_string(),
                        level: CheckLevel::Pass,
                        detail: format!("clean across {} installed location(s)", targets.len()),
                        fix: None,
                    });
                }
            }
            Err(err) => {
                checks.push(CheckItem {
                    check: "skills-scan".to_string(),
                    level: CheckLevel::Warn,
                    detail: format!("scan error: {err:#}"),
                    fix: Some("agent-gate scan-installed".to_string()),
                });
            }
        }
    }

    // 8. Tamper-evident audit chain verification
    let audit_path = audit::resolve_path(
        &cfg.as_ref()
            .map(|c| c.audit.path.clone())
            .unwrap_or_else(|| Config::default().audit.path),
    );
    match audit::verify_chain(&audit_path) {
        Ok(rep) if rep.is_ok() => {
            checks.push(CheckItem {
                check: "audit-chain".to_string(),
                level: CheckLevel::Pass,
                detail: format!(
                    "{} verified, {} legacy ({} total entries)",
                    rep.verified_lines, rep.legacy_lines, rep.total_lines
                ),
                fix: None,
            });
        }
        Ok(rep) => {
            checks.push(CheckItem {
                check: "audit-chain".to_string(),
                level: CheckLevel::Fail,
                detail: format!("{} integrity error(s): {}", rep.errors.len(), rep.errors[0]),
                fix: Some("agent-gate audit-verify".to_string()),
            });
        }
        Err(err) => {
            checks.push(CheckItem {
                check: "audit-chain".to_string(),
                level: CheckLevel::Warn,
                detail: format!("could not verify {}: {err:#}", audit_path.display()),
                fix: None,
            });
        }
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

    let bom = if include_bom {
        Some(AgentBom {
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
        })
    } else {
        None
    };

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
                println!("  [{:<5}] {} — {}", f.status.as_str(), f.target, f.detail);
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
            let st = if !c.detected {
                "absent"
            } else if c.hooked && c.post_hooked {
                "hooked (pre+post)"
            } else if c.hooked {
                "hooked (pre)"
            } else {
                "unhooked"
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
