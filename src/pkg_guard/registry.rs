//! Opt-in live package verification against OSV.dev and official registries.
//!
//! Only invoked by `agent-gate check-pkg` or when `supply_chain.verify: true`
//! is enabled in `agent-gate.yaml`. Enforces strict timeouts and bounded reads.

use std::io::Read;
use std::time::Duration;

use serde::Serialize;
use serde_json::{json, Value};

use crate::audit;

use super::{Ecosystem, PackageRef};

const MAX_RESPONSE_BYTES: u64 = 4 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct VerifyEndpoints {
    pub osv_url: String,
    pub npm_base: String,
    pub pypi_base: String,
    pub cargo_base: String,
}

impl Default for VerifyEndpoints {
    fn default() -> Self {
        Self {
            osv_url: "https://api.osv.dev/v1/query".to_string(),
            npm_base: "https://registry.npmjs.org".to_string(),
            pypi_base: "https://pypi.org/pypi".to_string(),
            cargo_base: "https://crates.io/api/v1/crates".to_string(),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct VulnFinding {
    pub id: String,
    pub is_malware: bool,
    pub is_critical: bool,
    pub summary: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct RegistryReport {
    pub exists: bool,
    pub age_days: Option<u64>,
    pub latest_version: Option<String>,
    pub vulns: Vec<VulnFinding>,
    pub network_error: Option<String>,
}

/// Query OSV.dev and the official package registry for `pkg`.
pub fn verify_live(
    pkg: &PackageRef,
    timeout_secs: u64,
    endpoints: &VerifyEndpoints,
) -> RegistryReport {
    let timeout = Duration::from_secs(timeout_secs.max(1));
    let agent = ureq::AgentBuilder::new()
        .timeout_connect(timeout)
        .timeout_read(timeout)
        .user_agent(concat!("agent-gate/", env!("CARGO_PKG_VERSION")))
        .build();

    let mut report = RegistryReport {
        exists: true,
        age_days: None,
        latest_version: None,
        vulns: Vec::new(),
        network_error: None,
    };

    match query_registry(&agent, endpoints, pkg) {
        Ok((exists, age_days, latest)) => {
            report.exists = exists;
            report.age_days = age_days;
            report.latest_version = latest;
        }
        Err(err) => {
            report.network_error = Some(err);
        }
    }

    if report.exists {
        let effective_version = pkg.version.as_deref().or(report.latest_version.as_deref());
        match query_osv(&agent, &endpoints.osv_url, pkg, effective_version) {
            Ok(vulns) => report.vulns = vulns,
            Err(err) => {
                if report.network_error.is_none() {
                    report.network_error = Some(err);
                }
            }
        }
    }
    report
}

fn read_json_bounded(resp: ureq::Response) -> Result<Value, String> {
    let mut buf = Vec::new();
    resp.into_reader()
        .take(MAX_RESPONSE_BYTES + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("read error: {e}"))?;
    if buf.len() as u64 > MAX_RESPONSE_BYTES {
        return Err("response exceeded 4 MiB safety limit".to_string());
    }
    serde_json::from_slice(&buf).map_err(|e| format!("invalid JSON response: {e}"))
}

fn query_osv(
    agent: &ureq::Agent,
    osv_url: &str,
    pkg: &PackageRef,
    effective_version: Option<&str>,
) -> Result<Vec<VulnFinding>, String> {
    let mut body = json!({
        "package": {
            "name": pkg.name,
            "ecosystem": pkg.ecosystem.osv_name(),
        }
    });
    if let Some(ver) = effective_version {
        if let Some(obj) = body.as_object_mut() {
            obj.insert("version".to_string(), json!(ver));
        }
    }
    let resp = agent
        .post(osv_url)
        .send_json(&body)
        .map_err(|e| format!("OSV query failed: {e}"))?;
    let val = read_json_bounded(resp)?;
    Ok(parse_osv_vulns(&val))
}

pub(super) fn parse_osv_vulns(val: &Value) -> Vec<VulnFinding> {
    let mut findings = Vec::new();
    let Some(vulns) = val.get("vulns").and_then(Value::as_array) else {
        return findings;
    };
    for v in vulns.iter().take(20) {
        let id = v
            .get("id")
            .and_then(Value::as_str)
            .unwrap_or("UNKNOWN")
            .to_string();
        let summary = v
            .get("summary")
            .and_then(Value::as_str)
            .unwrap_or("known security advisory")
            .to_string();
        let is_malware = id.starts_with("MAL-");
        let sev = v
            .pointer("/database_specific/severity")
            .and_then(Value::as_str)
            .unwrap_or("");
        let is_critical =
            is_malware || sev.eq_ignore_ascii_case("CRITICAL") || sev.eq_ignore_ascii_case("HIGH");
        findings.push(VulnFinding {
            id,
            is_malware,
            is_critical,
            summary,
        });
    }
    findings
}

fn query_registry(
    agent: &ureq::Agent,
    endpoints: &VerifyEndpoints,
    pkg: &PackageRef,
) -> Result<(bool, Option<u64>, Option<String>), String> {
    let encoded_name = pkg.name.replace('/', "%2F");
    let url = match pkg.ecosystem {
        Ecosystem::Npm => format!(
            "{}/{encoded_name}",
            endpoints.npm_base.trim_end_matches('/')
        ),
        Ecosystem::PyPi => format!(
            "{}/{}/json",
            endpoints.pypi_base.trim_end_matches('/'),
            pkg.name
        ),
        Ecosystem::Cargo => format!(
            "{}/{}",
            endpoints.cargo_base.trim_end_matches('/'),
            pkg.name
        ),
    };
    let resp = match agent.get(&url).call() {
        Ok(r) => r,
        Err(ureq::Error::Status(404, _)) => return Ok((false, None, None)),
        Err(err) => return Err(format!("registry lookup failed: {err}")),
    };
    let val = read_json_bounded(resp)?;
    let (age_days, latest) = parse_registry_metadata(pkg.ecosystem, &val);
    Ok((true, age_days, latest))
}

pub(super) fn parse_registry_metadata(
    ecosystem: Ecosystem,
    val: &Value,
) -> (Option<u64>, Option<String>) {
    let (created, latest) = match ecosystem {
        Ecosystem::Npm => (
            val.pointer("/time/created")
                .and_then(Value::as_str)
                .map(str::to_string),
            val.pointer("/dist-tags/latest")
                .and_then(Value::as_str)
                .map(str::to_string),
        ),
        Ecosystem::PyPi => (
            earliest_pypi_upload(val),
            val.pointer("/info/version")
                .and_then(Value::as_str)
                .map(str::to_string),
        ),
        Ecosystem::Cargo => (
            val.pointer("/crate/created_at")
                .and_then(Value::as_str)
                .map(str::to_string),
            val.pointer("/crate/max_stable_version")
                .or_else(|| val.pointer("/crate/newest_version"))
                .and_then(Value::as_str)
                .map(str::to_string),
        ),
    };
    let age_days = created.as_deref().and_then(age_days_from_iso8601);
    (age_days, latest)
}

fn earliest_pypi_upload(val: &Value) -> Option<String> {
    let releases = val.get("releases")?.as_object()?;
    let mut earliest: Option<&str> = None;
    for files in releases.values() {
        let Some(arr) = files.as_array() else {
            continue;
        };
        for file in arr {
            let Some(ts) = file
                .get("upload_time_iso_8601")
                .or_else(|| file.get("upload_time"))
                .and_then(Value::as_str)
            else {
                continue;
            };
            if earliest.is_none_or(|cur| ts < cur) {
                earliest = Some(ts);
            }
        }
    }
    earliest.map(str::to_string)
}

/// Parse an ISO-8601 prefix (`YYYY-MM-DD`) and return whole days elapsed until now.
pub(super) fn age_days_from_iso8601(ts: &str) -> Option<u64> {
    let date = ts.get(..10)?;
    let mut parts = date.split('-');
    let y: i64 = parts.next()?.parse().ok()?;
    let m: u32 = parts.next()?.parse().ok()?;
    let d: u32 = parts.next()?.parse().ok()?;
    if !(1..=12).contains(&m) || !(1..=31).contains(&d) {
        return None;
    }
    let created_days = days_from_civil(y, m, d);
    let now_days = (audit::now_unix() / 86_400) as i64;
    Some(now_days.saturating_sub(created_days).max(0) as u64)
}

/// Howard Hinnant's civil-to-days algorithm (days since 1970-01-01).
fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = year - i64::from(month <= 2);
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m = month as u64;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + day as u64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe as i64 - 719_468
}
