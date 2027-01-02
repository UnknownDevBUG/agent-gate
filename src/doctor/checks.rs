//! Individual health audit checks executed by `doctor::diagnose`.

use std::path::Path;

use crate::config::{Config, Mode};
use crate::connectors::ConnectorAudit;
use crate::policy::CompiledPolicy;
use crate::scan::Severity;
use crate::{audit, mcp_wrap, policy, scan};

use super::{CheckItem, CheckLevel, McpBomEntry};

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

pub(super) fn check_policy(resolved: &Path, checks: &mut Vec<CheckItem>) -> Option<Config> {
    match crate::load_config(resolved) {
        Ok(c) => match CompiledPolicy::compile(&c.rules) {
            Ok(_) => {
                let mut lints = crate::config::lint_schema(resolved).unwrap_or_default();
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
                        detail: format!("{} lint warning(s) - {}", lints.len(), lints[0]),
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
    }
}

pub(super) fn check_mode_and_self_protect(c: &Config, checks: &mut Vec<CheckItem>) {
    checks.push(if c.mode == Mode::Enforce {
        CheckItem {
            check: "mode".to_string(),
            level: CheckLevel::Pass,
            detail: "enforce (blocking enabled)".to_string(),
            fix: None,
        }
    } else {
        CheckItem {
            check: "mode".to_string(),
            level: CheckLevel::Warn,
            detail: "observe (logging only; dangerous commands are NOT blocked)".to_string(),
            fix: Some("agent-gate mode enforce".to_string()),
        }
    });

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
            detail: "disabled (agent can tamper with policy or unhook itself)".to_string(),
            fix: Some("Set `self_protect: true` in agent-gate.yaml".to_string()),
        }
    });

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

pub(super) fn check_os_lock(resolved: &Path, locked: bool) -> CheckItem {
    if locked {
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
    }
}

pub(super) fn check_hooks(conn_audits: &[ConnectorAudit]) -> CheckItem {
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
        CheckItem {
            check: "hooks".to_string(),
            level: CheckLevel::Fail,
            detail: format!(
                "broken agent-gate binary path in hook config: {}",
                broken_bin.join(", ")
            ),
            fix: Some("agent-gate unhook && agent-gate setup --mcp".to_string()),
        }
    } else if !unhooked.is_empty() {
        CheckItem {
            check: "hooks".to_string(),
            level: CheckLevel::Warn,
            detail: format!(
                "detected agent(s) missing hooks (possibly overwritten by IDE update) - {}",
                unhooked.join(", ")
            ),
            fix: Some("agent-gate setup --mcp".to_string()),
        }
    } else {
        let hooked_n = detected.iter().filter(|c| c.hooked).count();
        CheckItem {
            check: "hooks".to_string(),
            level: CheckLevel::Pass,
            detail: format!(
                "{hooked_n}/{} detected agent(s) hooked and verified",
                detected.len()
            ),
            fix: None,
        }
    }
}

pub(super) fn check_mcp(
    home: Option<&Path>,
    cwd: Option<&Path>,
    checks: &mut Vec<CheckItem>,
) -> Vec<McpBomEntry> {
    let mut mcp_configs = Vec::new();
    let (mut wrapped, mut total) = (0usize, 0usize);
    if let Some(h) = home {
        for s in mcp_wrap::discover_summaries(h, cwd) {
            wrapped += s.wrapped;
            total += s.total_stdio;
            mcp_configs.push(McpBomEntry {
                path: s.path,
                wrapped: s.wrapped,
                total_stdio: s.total_stdio,
            });
        }
    }
    checks.push(if total > wrapped {
        CheckItem {
            check: "mcp".to_string(),
            level: CheckLevel::Warn,
            detail: format!(
                "{wrapped}/{total} stdio MCP server(s) wrapped ({} unwrapped)",
                total - wrapped
            ),
            fix: Some("agent-gate mcp-wrap".to_string()),
        }
    } else {
        CheckItem {
            check: "mcp".to_string(),
            level: CheckLevel::Pass,
            detail: format!("{wrapped}/{total} stdio MCP server(s) protected"),
            fix: None,
        }
    });
    mcp_configs
}

pub(super) fn check_installed_skills(home: &Path, cwd: Option<&Path>) -> CheckItem {
    match scan::scan_installed(home, cwd) {
        Ok((targets, findings)) => {
            let high = findings
                .iter()
                .filter(|f| f.severity == Severity::High)
                .count();
            let med = findings.len().saturating_sub(high);
            if high > 0 {
                CheckItem {
                    check: "skills-scan".to_string(),
                    level: CheckLevel::Fail,
                    detail: format!(
                        "{high} high, {med} medium finding(s) across {} installed location(s)",
                        targets.len()
                    ),
                    fix: Some("agent-gate scan-installed".to_string()),
                }
            } else if med > 0 {
                CheckItem {
                    check: "skills-scan".to_string(),
                    level: CheckLevel::Warn,
                    detail: format!(
                        "{med} medium finding(s) across {} installed location(s)",
                        targets.len()
                    ),
                    fix: Some("agent-gate scan-installed".to_string()),
                }
            } else {
                CheckItem {
                    check: "skills-scan".to_string(),
                    level: CheckLevel::Pass,
                    detail: format!("clean across {} installed location(s)", targets.len()),
                    fix: None,
                }
            }
        }
        Err(err) => CheckItem {
            check: "skills-scan".to_string(),
            level: CheckLevel::Warn,
            detail: format!("scan error: {err:#}"),
            fix: Some("agent-gate scan-installed".to_string()),
        },
    }
}

pub(super) fn check_audit_chain(cfg: Option<&Config>) -> CheckItem {
    let audit_path = audit::resolve_path(
        &cfg.map(|c| c.audit.path.clone())
            .unwrap_or_else(|| Config::default().audit.path),
    );
    match audit::verify_chain(&audit_path) {
        Ok(rep) if rep.is_ok() => CheckItem {
            check: "audit-chain".to_string(),
            level: CheckLevel::Pass,
            detail: format!(
                "{} verified, {} legacy ({} total entries)",
                rep.verified_lines, rep.legacy_lines, rep.total_lines
            ),
            fix: None,
        },
        Ok(rep) => CheckItem {
            check: "audit-chain".to_string(),
            level: CheckLevel::Fail,
            detail: format!(
                "{} integrity error(s) - {}",
                rep.errors.len(),
                rep.errors[0]
            ),
            fix: Some("agent-gate audit-verify".to_string()),
        },
        Err(err) => CheckItem {
            check: "audit-chain".to_string(),
            level: CheckLevel::Warn,
            detail: format!("could not verify {}: {err:#}", audit_path.display()),
            fix: None,
        },
    }
}
