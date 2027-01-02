//! Package supply-chain verification for AI-initiated installs (OWASP ASI04).
//!
//! Two defense tiers:
//! - Level A (always-on offline, < 0.1 ms, zero network): detects direct URL/git
//!   installs and typosquatting/slopsquatting against high-target packages.
//! - Level B (opt-in live via `agent-gate check-pkg` or `supply_chain.verify: true`):
//!   queries OSV.dev (malware `MAL-*` and critical CVEs) and official registries
//!   (non-existent hallucinated names and brand-new packages `< min_age_days`).

mod parse;
mod registry;
mod typosquat;

use std::process::ExitCode;

use anyhow::{bail, Result};
use serde::Serialize;

use crate::config::{Action, SupplyChainConfig};
use crate::policy::Evaluation;

pub use parse::{extract_install_packages, parse_package_spec};
pub use registry::VerifyEndpoints;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Ecosystem {
    Npm,
    PyPi,
    Cargo,
}

impl Ecosystem {
    pub fn parse_str(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "npm" | "node" | "pnpm" | "yarn" | "bun" | "js" => Some(Self::Npm),
            "pypi" | "pip" | "python" | "uv" | "py" => Some(Self::PyPi),
            "cargo" | "crates" | "crates.io" | "rust" => Some(Self::Cargo),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Npm => "npm",
            Self::PyPi => "pypi",
            Self::Cargo => "cargo",
        }
    }

    pub fn osv_name(self) -> &'static str {
        match self {
            Self::Npm => "npm",
            Self::PyPi => "PyPI",
            Self::Cargo => "crates.io",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PackageRef {
    pub ecosystem: Ecosystem,
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub direct_url: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum RiskLevel {
    Clean,
    Warn,
    Critical,
}

#[derive(Debug, Clone, Serialize)]
pub struct PkgCheckFinding {
    pub level: RiskLevel,
    pub rule: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct PkgCheckResult {
    pub package: PackageRef,
    pub verdict: RiskLevel,
    pub findings: Vec<PkgCheckFinding>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub live: Option<registry::RegistryReport>,
}

/// Evaluate shell candidates for unsafe package installations (Level A offline + opt-in Level B).
pub fn evaluate_command(config: &SupplyChainConfig, candidates: &[String]) -> Option<Evaluation> {
    if !config.enabled {
        return None;
    }
    evaluate_command_with_endpoints(config, candidates, &VerifyEndpoints::default())
}

pub fn evaluate_command_with_endpoints(
    config: &SupplyChainConfig,
    candidates: &[String],
    endpoints: &VerifyEndpoints,
) -> Option<Evaluation> {
    let mut pkgs = Vec::new();
    for cand in candidates {
        for pkg in extract_install_packages(cand) {
            if !pkgs.contains(&pkg) {
                pkgs.push(pkg);
            }
        }
    }
    if pkgs.is_empty() {
        return None;
    }

    let mut worst: Option<Evaluation> = None;
    for pkg in pkgs.into_iter().take(8) {
        let res = check_package(
            &pkg,
            config.verify,
            config.min_age_days,
            config.timeout_secs,
            config.fail_closed,
            config.block_direct_urls,
            endpoints,
        );
        if let Some(ev) = result_to_evaluation(&res) {
            if worst
                .as_ref()
                .is_none_or(|cur| ev.action.rank() > cur.action.rank())
            {
                worst = Some(ev);
            }
            if worst.as_ref().is_some_and(|w| w.action == Action::Block) {
                break;
            }
        }
    }
    worst
}

/// Run `agent-gate check-pkg <ecosystem> <package> [--offline] [--min-age-days N] [--json]`.
pub fn run_cli(
    ecosystem_raw: &str,
    spec: &str,
    offline: bool,
    min_age_days: u32,
    as_json: bool,
) -> Result<ExitCode> {
    let Some(ecosystem) = Ecosystem::parse_str(ecosystem_raw) else {
        bail!("unsupported ecosystem '{ecosystem_raw}' (expected: npm, pypi, cargo)");
    };
    let pkg = parse_package_spec(ecosystem, spec)
        .ok_or_else(|| anyhow::anyhow!("invalid package specifier '{spec}'"))?;
    let res = check_package(
        &pkg,
        !offline,
        min_age_days,
        6,
        false,
        false,
        &VerifyEndpoints::default(),
    );

    if as_json {
        println!("{}", serde_json::to_string_pretty(&res)?);
    } else {
        print_human_report(&res, offline);
    }

    Ok(match res.verdict {
        RiskLevel::Clean => ExitCode::SUCCESS,
        RiskLevel::Warn => ExitCode::from(1),
        RiskLevel::Critical => ExitCode::from(2),
    })
}

fn print_human_report(res: &PkgCheckResult, offline: bool) {
    let mode = if offline { "offline" } else { "live" };
    let ver = res.package.version.as_deref().unwrap_or("latest");
    let status = match res.verdict {
        RiskLevel::Clean => "CLEAN",
        RiskLevel::Warn => "WARN",
        RiskLevel::Critical => "CRITICAL",
    };
    println!(
        "agent-gate check-pkg ({mode}): {}:{}@{ver} -> {status}",
        res.package.ecosystem.as_str(),
        res.package.name
    );
    if let Some(live) = &res.live {
        if live.exists {
            let age = live
                .age_days
                .map(|d| format!("{d}d"))
                .unwrap_or_else(|| "unknown".to_string());
            let latest = live.latest_version.as_deref().unwrap_or("-");
            println!(
                "  registry: exists (age={age}, latest={latest}, osv_vulns={})",
                live.vulns.len()
            );
        } else {
            println!("  registry: NOT FOUND (404)");
        }
    }
    for f in &res.findings {
        println!("  [{:?}] {}: {}", f.level, f.rule, f.message);
    }
}

pub fn check_package(
    pkg: &PackageRef,
    live: bool,
    min_age_days: u32,
    timeout_secs: u64,
    fail_closed: bool,
    block_direct_urls: bool,
    endpoints: &VerifyEndpoints,
) -> PkgCheckResult {
    let mut findings = Vec::new();
    if let Some(url) = &pkg.direct_url {
        findings.push(PkgCheckFinding {
            level: if block_direct_urls {
                RiskLevel::Critical
            } else {
                RiskLevel::Warn
            },
            rule: "pkg-direct-url".to_string(),
            message: format!("installing package directly from unverified URL/VCS '{url}'"),
        });
    } else if let Some(target) = typosquat::check_typosquat(pkg.ecosystem, &pkg.name) {
        findings.push(PkgCheckFinding {
            level: RiskLevel::Warn,
            rule: "pkg-typosquat".to_string(),
            message: format!(
                "{} package '{}' closely resembles popular package '{target}' (possible typosquat/slopsquat)",
                pkg.ecosystem.as_str(),
                pkg.name
            ),
        });
    }

    let live_report = if live && pkg.direct_url.is_none() {
        let rep = registry::verify_live(pkg, timeout_secs, endpoints);
        apply_live_findings(&mut findings, pkg, &rep, min_age_days, fail_closed);
        Some(rep)
    } else {
        None
    };

    let verdict = findings
        .iter()
        .fold(RiskLevel::Clean, |acc, f| match (acc, f.level) {
            (RiskLevel::Critical, _) | (_, RiskLevel::Critical) => RiskLevel::Critical,
            (RiskLevel::Warn, _) | (_, RiskLevel::Warn) => RiskLevel::Warn,
            _ => RiskLevel::Clean,
        });

    PkgCheckResult {
        package: pkg.clone(),
        verdict,
        findings,
        live: live_report,
    }
}

fn apply_live_findings(
    findings: &mut Vec<PkgCheckFinding>,
    pkg: &PackageRef,
    rep: &registry::RegistryReport,
    min_age_days: u32,
    fail_closed: bool,
) {
    if !rep.exists {
        findings.push(PkgCheckFinding {
            level: RiskLevel::Critical,
            rule: "pkg-not-found".to_string(),
            message: format!(
                "{} package '{}' does not exist on the official registry (possible AI hallucination / slopsquatting)",
                pkg.ecosystem.as_str(),
                pkg.name
            ),
        });
        return;
    }
    for v in &rep.vulns {
        if v.is_malware {
            findings.push(PkgCheckFinding {
                level: RiskLevel::Critical,
                rule: "pkg-malware".to_string(),
                message: format!(
                    "OSV malware advisory {} on '{}': {}",
                    v.id, pkg.name, v.summary
                ),
            });
        } else if v.is_critical {
            findings.push(PkgCheckFinding {
                level: RiskLevel::Critical,
                rule: "pkg-critical-cve".to_string(),
                message: format!(
                    "high/critical OSV advisory {} on '{}': {}",
                    v.id, pkg.name, v.summary
                ),
            });
        } else {
            findings.push(PkgCheckFinding {
                level: RiskLevel::Warn,
                rule: "pkg-advisory".to_string(),
                message: format!("OSV advisory {} on '{}': {}", v.id, pkg.name, v.summary),
            });
        }
    }
    if min_age_days > 0 {
        if let Some(age) = rep.age_days {
            if age < u64::from(min_age_days) {
                findings.push(PkgCheckFinding {
                    level: RiskLevel::Warn,
                    rule: "pkg-too-new".to_string(),
                    message: format!(
                        "{} package '{}' was published only {age} day(s) ago (minimum policy threshold: {min_age_days} days)",
                        pkg.ecosystem.as_str(),
                        pkg.name
                    ),
                });
            }
        }
    }
    if let Some(err) = &rep.network_error {
        findings.push(PkgCheckFinding {
            level: if fail_closed {
                RiskLevel::Critical
            } else {
                RiskLevel::Warn
            },
            rule: "pkg-verify-unavailable".to_string(),
            message: format!(
                "live package verification unavailable for '{}': {err}",
                pkg.name
            ),
        });
    }
}

fn result_to_evaluation(res: &PkgCheckResult) -> Option<Evaluation> {
    let top = res
        .findings
        .iter()
        .find(|f| f.level == RiskLevel::Critical)
        .or_else(|| res.findings.iter().find(|f| f.level == RiskLevel::Warn))?;
    let action = match top.level {
        RiskLevel::Critical => Action::Block,
        RiskLevel::Warn => Action::Ask,
        RiskLevel::Clean => return None,
    };
    Some(Evaluation {
        action,
        rule: Some(top.rule.clone()),
        reason: Some(top.message.clone()),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::net::TcpListener;
    use std::thread;

    #[test]
    fn extracts_packages_across_npm_pypi_and_cargo() {
        let npm = extract_install_packages("npm install -D lodahs@4.17.21 react");
        assert_eq!(npm.len(), 2);
        assert_eq!(npm[0].name, "lodahs");
        assert_eq!(npm[0].version.as_deref(), Some("4.17.21"));
        assert_eq!(npm[1].name, "react");

        let pip = extract_install_packages("pip3 install -r requirements.txt reqeusts==2.31.0");
        assert_eq!(pip.len(), 1);
        assert_eq!(pip[0].name, "reqeusts");
        assert_eq!(pip[0].version.as_deref(), Some("2.31.0"));

        let url = extract_install_packages("uv pip install git+https://evil.example/pkg.git");
        assert_eq!(url.len(), 1);
        assert!(url[0].direct_url.is_some());

        let cargo = extract_install_packages("cargo add sedre --features derive");
        assert_eq!(cargo.len(), 1);
        assert_eq!(cargo[0].name, "sedre");
    }

    #[test]
    fn offline_typosquat_catches_lookalikes_with_zero_fp_on_exact_names() {
        for (eco, bad, expected) in [
            (Ecosystem::Npm, "lodahs", "lodash"),
            (Ecosystem::Npm, "lo_dash", "lodash"),
            (Ecosystem::PyPi, "reqeusts", "requests"),
            (Ecosystem::PyPi, "coloroma", "colorama"),
            (Ecosystem::Cargo, "sedre", "serde"),
        ] {
            let hit = typosquat::check_typosquat(eco, bad);
            assert_eq!(hit, Some(expected), "missed typosquat {bad}");
        }
        for (eco, good) in [
            (Ecosystem::Npm, "lodash"),
            (Ecosystem::Npm, "@types/react"),
            (Ecosystem::PyPi, "requests"),
            (Ecosystem::PyPi, "scikit_learn"),
            (Ecosystem::Cargo, "serde"),
            (Ecosystem::Cargo, "serde_json"),
        ] {
            assert_eq!(
                typosquat::check_typosquat(eco, good),
                None,
                "false positive on {good}"
            );
        }
    }

    #[test]
    fn osv_and_registry_parsers_classify_malware_cve_404_and_age() {
        let osv_json: serde_json::Value = serde_json::json!({
            "vulns": [
                {"id": "MAL-2026-9999", "summary": "steals ~/.ssh and .env"},
                {"id": "GHSA-xxxx-yyyy", "summary": "RCE", "database_specific": {"severity": "CRITICAL"}}
            ]
        });
        let vulns = registry::parse_osv_vulns(&osv_json);
        assert_eq!(vulns.len(), 2);
        assert!(vulns[0].is_malware && vulns[0].is_critical);
        assert!(!vulns[1].is_malware && vulns[1].is_critical);

        let npm_meta = serde_json::json!({
            "time": {"created": "2020-01-01T00:00:00Z"},
            "dist-tags": {"latest": "4.17.21"}
        });
        let (age, latest) = registry::parse_registry_metadata(Ecosystem::Npm, &npm_meta);
        assert!(age.unwrap_or(0) > 365);
        assert_eq!(latest.as_deref(), Some("4.17.21"));

        let pypi_meta = serde_json::json!({
            "info": {"version": "2.31.0"},
            "releases": {"0.1.0": [{"upload_time_iso_8601": "2027-01-01T00:00:00Z"}]}
        });
        let (py_age, py_latest) = registry::parse_registry_metadata(Ecosystem::PyPi, &pypi_meta);
        assert!(py_age.unwrap_or(99) < 30);
        assert_eq!(py_latest.as_deref(), Some("2.31.0"));

        let pkg = PackageRef {
            ecosystem: Ecosystem::Npm,
            name: "evil-pkg".to_string(),
            version: None,
            direct_url: None,
        };
        let mut findings = Vec::new();
        apply_live_findings(
            &mut findings,
            &pkg,
            &registry::RegistryReport {
                exists: false,
                age_days: None,
                latest_version: None,
                vulns: Vec::new(),
                network_error: None,
            },
            30,
            false,
        );
        assert_eq!(findings[0].level, RiskLevel::Critical);
        assert_eq!(findings[0].rule, "pkg-not-found");

        let mut mal_findings = Vec::new();
        apply_live_findings(
            &mut mal_findings,
            &pkg,
            &registry::RegistryReport {
                exists: true,
                age_days: Some(2),
                latest_version: Some("0.0.1".to_string()),
                vulns,
                network_error: None,
            },
            30,
            false,
        );
        assert!(mal_findings.iter().any(|f| f.rule == "pkg-malware"));
        assert!(mal_findings.iter().any(|f| f.rule == "pkg-critical-cve"));
        assert!(mal_findings.iter().any(|f| f.rule == "pkg-too-new"));
    }

    #[test]
    fn live_verifier_blocks_malware_and_404_and_warns_on_brand_new_pkg() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        // Skip only when an outer no-network sandbox forbids loopback TCP connect().
        if let Err(err) = std::net::TcpStream::connect(addr) {
            if err.kind() == std::io::ErrorKind::PermissionDenied {
                return;
            }
        }
        let _ = listener.accept();
        let handle = thread::spawn(move || {
            for _ in 0..5 {
                let (mut stream, _) = listener.accept().unwrap();
                let Ok(crate::http_wire::HttpReadOutcome::Ready(req)) =
                    crate::http_wire::read_http1_request(&mut stream, 65_536)
                else {
                    break;
                };
                let body_str = String::from_utf8_lossy(&req.body);
                let (status, body) = if req.path.starts_with("/ghost-pkg") {
                    ("404 Not Found", r#"{"error":"not found"}"#)
                } else if req.path.starts_with("/evil-pkg") {
                    (
                        "200 OK",
                        r#"{"time":{"created":"2020-01-01T00:00:00Z"},"dist-tags":{"latest":"1.0.0"}}"#,
                    )
                } else if req.path.starts_with("/brand-new-pkg") {
                    (
                        "200 OK",
                        r#"{"time":{"created":"2027-01-01T00:00:00Z"},"dist-tags":{"latest":"0.0.1"}}"#,
                    )
                } else if body_str.contains("\"evil-pkg\"") {
                    (
                        "200 OK",
                        r#"{"vulns":[{"id":"MAL-2026-9999","summary":"steals ~/.ssh and .env"}]}"#,
                    )
                } else {
                    ("200 OK", r#"{}"#)
                };
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes());
            }
        });

        let endpoints = VerifyEndpoints {
            osv_url: format!("http://{addr}/v1/query"),
            npm_base: format!("http://{addr}"),
            pypi_base: format!("http://{addr}"),
            cargo_base: format!("http://{addr}"),
        };
        let cfg = SupplyChainConfig {
            enabled: true,
            verify: true,
            min_age_days: 30,
            timeout_secs: 3,
            fail_closed: false,
            block_direct_urls: false,
        };

        let ev_404 = evaluate_command_with_endpoints(
            &cfg,
            &["npm install ghost-pkg".to_string()],
            &endpoints,
        )
        .expect("404 must block");
        assert_eq!(ev_404.action, Action::Block, "got: {ev_404:?}");
        assert_eq!(ev_404.rule.as_deref(), Some("pkg-not-found"));

        let ev_mal = evaluate_command_with_endpoints(
            &cfg,
            &["npm install evil-pkg".to_string()],
            &endpoints,
        )
        .expect("malware must block");
        assert_eq!(ev_mal.action, Action::Block, "got: {ev_mal:?}");
        assert_eq!(ev_mal.rule.as_deref(), Some("pkg-malware"));

        let ev_new = evaluate_command_with_endpoints(
            &cfg,
            &["npm install brand-new-pkg".to_string()],
            &endpoints,
        )
        .expect("brand new pkg must ask");
        assert_eq!(ev_new.action, Action::Ask, "got: {ev_new:?}");
        assert_eq!(ev_new.rule.as_deref(), Some("pkg-too-new"));

        let _ = handle.join();
    }
}
