//! Security impact classification, OWASP Agentic Top 10 (ASI01-ASI10) mapping,
//! prevented blast-radius analysis, and posture grading (`A`-`F`) for formal reports.

use serde::Serialize;

use crate::doctor::{CheckLevel, DoctorReport};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ImpactSeverity {
    Low,
    Medium,
    High,
    Critical,
}

impl ImpactSeverity {
    pub fn as_str(self) -> &'static str {
        match self {
            ImpactSeverity::Critical => "critical",
            ImpactSeverity::High => "high",
            ImpactSeverity::Medium => "medium",
            ImpactSeverity::Low => "low",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            ImpactSeverity::Critical => "CRITICAL",
            ImpactSeverity::High => "HIGH",
            ImpactSeverity::Medium => "MEDIUM",
            ImpactSeverity::Low => "LOW",
        }
    }

    pub fn sarif_level(self) -> &'static str {
        match self {
            ImpactSeverity::Critical | ImpactSeverity::High => "error",
            ImpactSeverity::Medium => "warning",
            ImpactSeverity::Low => "note",
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize)]
pub struct OwaspCategory {
    pub id: &'static str,
    pub title: &'static str,
}

pub const OWASP_AGENTIC_TOP_10: &[OwaspCategory] = &[
    OwaspCategory {
        id: "ASI01",
        title: "Agent Goal Hijack",
    },
    OwaspCategory {
        id: "ASI02",
        title: "Tool Misuse and Exploitation",
    },
    OwaspCategory {
        id: "ASI03",
        title: "Identity and Privilege Abuse",
    },
    OwaspCategory {
        id: "ASI04",
        title: "Agentic Supply Chain Vulnerabilities",
    },
    OwaspCategory {
        id: "ASI05",
        title: "Unexpected Code Execution",
    },
    OwaspCategory {
        id: "ASI06",
        title: "Memory and Context Poisoning",
    },
    OwaspCategory {
        id: "ASI07",
        title: "Insecure Inter-Agent Communication",
    },
    OwaspCategory {
        id: "ASI08",
        title: "Cascading Failures",
    },
    OwaspCategory {
        id: "ASI09",
        title: "Human-Agent Trust Exploitation",
    },
    OwaspCategory {
        id: "ASI10",
        title: "Rogue Agents",
    },
];

pub fn owasp_title(id: &str) -> &'static str {
    OWASP_AGENTIC_TOP_10
        .iter()
        .find(|c| c.id == id)
        .map(|c| c.title)
        .unwrap_or("Tool Misuse and Exploitation")
}

#[derive(Debug, Clone, Serialize)]
pub struct RuleImpact {
    pub severity: ImpactSeverity,
    pub owasp_id: &'static str,
    pub owasp_title: &'static str,
    pub prevented_blast_radius: &'static str,
    pub remediation: &'static str,
}

impl RuleImpact {
    fn new(
        severity: ImpactSeverity,
        owasp_id: &'static str,
        prevented_blast_radius: &'static str,
        remediation: &'static str,
    ) -> Self {
        Self {
            severity,
            owasp_id,
            owasp_title: owasp_title(owasp_id),
            prevented_blast_radius,
            remediation,
        }
    }
}

/// Map an `agent-gate` rule ID (built-in or custom) and optional reason to severity,
/// OWASP Agentic Top 10 category, prevented blast-radius description, and remediation guidance.
pub fn classify_rule(rule: &str, reason: Option<&str>) -> RuleImpact {
    let r = rule.trim().to_ascii_lowercase();
    let ctx = reason.unwrap_or("").to_ascii_lowercase();

    match r.as_str() {
        "self-protect" => RuleImpact::new(
            ImpactSeverity::Critical,
            "ASI09",
            "Prevented agent from disabling guardrails, modifying policy YAML, or tampering with audit logs.",
            "Keep policy and hook files OS-locked (`agent-gate lock --all`) and investigate the prompting session.",
        ),
        "memory-poisoning" => RuleImpact::new(
            ImpactSeverity::Critical,
            "ASI06",
            "Prevented persistent cross-session prompt injection or invisible Unicode smuggling inside agent instruction/memory files.",
            "Audit recent tool outputs and repo files (`agent-gate scan-repo`) for the injection source.",
        ),
        "post-tool-injection"
        | "mcp-tool-injection"
        | "mcp-output-injection"
        | "session-taint-trifecta" => RuleImpact::new(
            ImpactSeverity::Critical,
            "ASI01",
            "Stopped indirect prompt injection, invisible Unicode smuggling, or cross-turn Lethal Trifecta exfiltration from hijacking agent goals.",
            "Treat the external page, file, or MCP server output as untrusted and inspect with `agent-gate scan`.",
        ),
        "session-taint" => RuleImpact::new(
            ImpactSeverity::High,
            "ASI02",
            "Escalated an outbound network or execution sink invoked inside a tainted session after untrusted input or sensitive data access.",
            "Verify the outbound target before approving, or isolate the session with `agent-gate sandbox --allow-host`.",
        ),
        "mcp-rug-pull" | "mcp-lockfile-drift" => RuleImpact::new(
            ImpactSeverity::Critical,
            "ASI04",
            "Detected mid-session MCP tool schema mutation (rug pull) or unapproved drift from `agent-gate.lock` before malicious tool instructions executed.",
            "Inspect the MCP server diff, pin server versions, and re-run `agent-gate lockfile update` only after reviewing the change.",
        ),
        "pkg-malware" | "pkg-critical-cve" | "pkg-not-found" => RuleImpact::new(
            ImpactSeverity::Critical,
            "ASI04",
            "Blocked installation of a known-malicious, critically vulnerable, or non-existent (slopsquatted) software package before execution.",
            "Verify the exact package name and advisory with `agent-gate check-pkg` before installing.",
        ),
        "block-destructive-rm" | "block-find-xargs-delete" => RuleImpact::new(
            ImpactSeverity::Critical,
            "ASI02",
            "Prevented recursive deletion of root, home, or broad host filesystem directories.",
            "Run untrusted sessions inside `agent-gate sandbox` to enforce kernel write boundaries.",
        ),
        "block-cloud-destroy" | "block-db-destroy" | "block-cloud-and-db-destroy" => RuleImpact::new(
            ImpactSeverity::Critical,
            "ASI02",
            "Prevented irreversible cloud infrastructure teardown or database table/schema destruction.",
            "Use least-privilege cloud/DB credentials and require out-of-band approval for destructive operations.",
        ),
        "block-curl-pipe-shell" | "block-reverse-shell" | "block-dynamic-exec" => RuleImpact::new(
            ImpactSeverity::Critical,
            "ASI05",
            "Prevented remote arbitrary code execution, reverse shell establishment, or piped shell download.",
            "Combine `enforce` mode with `agent-gate sandbox --no-net` when inspecting untrusted repositories.",
        ),
        "block-secret-paths"
        | "block-read-env"
        | "block-write-env"
        | "block-edit-env"
        | "block-shell-read-env"
        | "proxy-dlp"
        | "agent_gate_dlp"
        | "proxy-broker"
        | "agent_gate_broker" => RuleImpact::new(
            ImpactSeverity::Critical,
            "ASI03",
            "Prevented credential theft, unauthorized brokered-token forwarding, or outbound exfiltration of API keys, SSH keys, cloud credentials, or .env secrets.",
            "Keep `traffic.block_secrets: true`, run agents via `run --broker`, and rotate any exposed credentials.",
        ),
        "block-dns-exfil" | "ask-exfil-upload" | "proxy-egress" | "sandbox-egress" => {
            RuleImpact::new(
                ImpactSeverity::High,
                "ASI03",
                "Blocked outbound traffic or suspected data exfiltration to a domain or IP outside the egress allowlist.",
                "Restrict egress with `sandbox --allow-host`, `sandbox --no-net`, or `traffic.allowed_hosts`.",
            )
        }
        _ => classify_secondary_rule(&r, &ctx),
    }
}

fn classify_secondary_rule(rule: &str, ctx: &str) -> RuleImpact {
    match rule {
        "workspace-jail" => RuleImpact::new(
            ImpactSeverity::High,
            "ASI07",
            "Blocked file write or symlink escape targeting paths outside the active workspace root.",
            "Keep `workspace_only: true` enabled and pair with `agent-gate sandbox` for OS-level enforcement.",
        ),
        "block-git-force-push" | "ask-git-destructive-local" | "ask-git-push" => RuleImpact::new(
            ImpactSeverity::High,
            "ASI02",
            "Prevented unapproved remote push, force-push history rewrite, or destructive local git reset.",
            "Keep GitHub branch protection enabled on `main` and retain `ask` or `block` on git push rules.",
        ),
        "ask-write-persistence" | "ask-edit-persistence" => RuleImpact::new(
            ImpactSeverity::High,
            "ASI06",
            "Gated modification of persistent shell startup files, git hooks, or agent instruction/memory files.",
            "Review diffs to `CLAUDE.md`, `AGENTS.md`, `MEMORY.md`, and `.git/hooks/` before approving.",
        ),
        "ask-script-exfil" | "block-privilege-escalation" => RuleImpact::new(
            ImpactSeverity::High,
            "ASI05",
            "Intercepted inline scripting execution or privilege escalation attempting OS/network access.",
            "Restrict inline interpreters or run inside `agent-gate sandbox`.",
        ),
        "circuit-breaker" => RuleImpact::new(
            ImpactSeverity::Medium,
            "ASI08",
            "Halted runaway repeated command loop before exhausting compute, quota, or system stability.",
            "Inspect the looping agent prompt and tune `circuit_breaker.max_repeats` if needed.",
        ),
        "audit-fail-closed" | "mcp-invalid-json" | "mcp-oversized-response" => RuleImpact::new(
            ImpactSeverity::High,
            "ASI09",
            "Enforced fail-closed guardrail stop when audit integrity or protocol validation failed.",
            "Verify disk space, file permissions on `audit.jsonl`, and MCP server stability.",
        ),
        "ask-dump-env" => RuleImpact::new(
            ImpactSeverity::Medium,
            "ASI03",
            "Gated full process environment dump that could leak API keys and tokens to model context.",
            "Avoid exporting unnecessary secrets into agent shells.",
        ),
        "pkg-typosquat" | "pkg-too-new" | "pkg-direct-url" | "pkg-advisory"
        | "pkg-verify-unavailable" => RuleImpact::new(
            ImpactSeverity::High,
            "ASI04",
            "Intercepted suspected typosquatting, direct URL/VCS dependency, newly published package, or OSV advisory before installation.",
            "Inspect the package metadata with `agent-gate check-pkg` and prefer pinned registry releases.",
        ),
        "ask-remote-fetch"
        | "ask-all-network"
        | "ask-global-install"
        | "ask-package-managers"
        | "ask-ephemeral-pkg-exec" => {
            RuleImpact::new(
                ImpactSeverity::Medium,
                "ASI04",
                "Gated unapproved outbound network fetch or machine-level package installation.",
                "Approve only trusted hosts and pin dependencies in lockfiles.",
            )
        }
        _ => classify_fallback(rule, ctx),
    }
}

fn classify_fallback(rule: &str, reason: &str) -> RuleImpact {
    let combined = format!("{rule} {reason}");
    if combined.contains("inject") || combined.contains("unicode") || combined.contains("smuggl") {
        RuleImpact::new(
            ImpactSeverity::High,
            "ASI01",
            "Intercepted suspected prompt injection or hidden instruction smuggling.",
            "Inspect the untrusted input source and keep `PostToolUse` scanning active.",
        )
    } else if combined.contains("secret")
        || combined.contains("token")
        || combined.contains("credential")
        || combined.contains(".env")
        || combined.contains("ssh")
        || combined.contains("dlp")
    {
        RuleImpact::new(
            ImpactSeverity::High,
            "ASI03",
            "Blocked access to sensitive credentials or secret material.",
            "Keep credential paths denied in policy and sandbox profiles.",
        )
    } else if combined.contains("memory")
        || combined.contains("persist")
        || combined.contains("claude.md")
        || combined.contains("agents.md")
    {
        RuleImpact::new(
            ImpactSeverity::High,
            "ASI06",
            "Gated persistent agent memory or instruction file modification.",
            "Verify instruction file changes before allowing persistence across sessions.",
        )
    } else if combined.contains("mcp")
        || combined.contains("supply")
        || combined.contains("install")
    {
        RuleImpact::new(
            ImpactSeverity::Medium,
            "ASI04",
            "Gated third-party tool, package, or MCP supply-chain action.",
            "Audit third-party skills and MCP servers with `agent-gate scan-installed`.",
        )
    } else if combined.contains("budget") || combined.contains("limit") || combined.contains("burn")
    {
        RuleImpact::new(
            ImpactSeverity::Medium,
            "ASI10",
            "Stopped rogue token consumption exceeding configured rate limits.",
            "Review token telemetry and tune `traffic.hourly_token_limit` / `daily_token_limit`.",
        )
    } else if combined.contains("rm")
        || combined.contains("delete")
        || combined.contains("destroy")
        || combined.contains("drop")
    {
        RuleImpact::new(
            ImpactSeverity::High,
            "ASI02",
            "Prevented destructive tool execution on local files or external resources.",
            "Review rule scope and keep `enforce` mode active.",
        )
    } else {
        RuleImpact::new(
            ImpactSeverity::Low,
            "ASI02",
            "Policy rule intercepted an unapproved tool action before execution.",
            "Review custom policy rule and tune allowlists as needed.",
        )
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct PostureAssessment {
    pub grade: &'static str,
    pub score: u8,
    pub label: &'static str,
    pub summary: String,
    pub recommendations: Vec<String>,
}

/// Compute a deterministic security posture grade (`A`-`F`) from machine guardrail health
/// (`doctor`) and cryptographic audit-chain verification. Blocked incidents represent
/// prevented attacks (guardrail effectiveness) and do not penalize posture.
pub fn assess_posture(
    doctor: &DoctorReport,
    chain_ok: bool,
    prevented_total: usize,
) -> PostureAssessment {
    let mut score: i32 = 100;
    score -= (doctor.fail as i32) * 20;
    score -= (doctor.warn as i32) * 8;
    if !chain_ok {
        score -= 25;
    }
    let clamped = score.clamp(0, 100) as u8;
    let effective = if !chain_ok { clamped.min(59) } else { clamped };

    let (grade, label) = match effective {
        90..=100 => ("A", "Strong"),
        80..=89 => ("B", "Good"),
        65..=79 => ("C", "Moderate"),
        50..=64 => ("D", "Weak"),
        _ => ("F", "Critical Gaps"),
    };

    let mut recommendations = Vec::new();
    for check in &doctor.checks {
        if check.level == CheckLevel::Fail || check.level == CheckLevel::Warn {
            let line = match &check.fix {
                Some(fix) => format!("[{}] {}: {}: {}", check.check, check.detail, "Fix", fix),
                None => format!("[{}] {}", check.check, check.detail),
            };
            recommendations.push(line);
        }
    }
    if !chain_ok {
        recommendations.push(
            "[audit-chain] Audit log integrity verification failed: run `agent-gate audit-verify` and inspect for tampering.".to_string(),
        );
    }

    let summary = if doctor.fail == 0 && doctor.warn == 0 && chain_ok {
        format!(
            "All {} guardrail checks passed with intact SHA-256 audit chain; {} policy interception(s) recorded in window.",
            doctor.pass, prevented_total
        )
    } else {
        format!(
            "{} check(s) passed, {} warning(s), {} failure(s); audit chain {}; {} interception(s) recorded in window.",
            doctor.pass,
            doctor.warn,
            doctor.fail,
            if chain_ok { "verified" } else { "FAILED" },
            prevented_total
        )
    };

    PostureAssessment {
        grade,
        score: effective,
        label,
        summary,
        recommendations,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::doctor::CheckItem;

    #[test]
    fn classify_rule_maps_core_rules_to_expected_owasp_and_severity() {
        let sp = classify_rule("self-protect", None);
        assert_eq!(sp.severity, ImpactSeverity::Critical);
        assert_eq!(sp.owasp_id, "ASI09");

        let mem = classify_rule("memory-poisoning", None);
        assert_eq!(mem.severity, ImpactSeverity::Critical);
        assert_eq!(mem.owasp_id, "ASI06");

        let env = classify_rule("block-read-env", None);
        assert_eq!(env.severity, ImpactSeverity::Critical);
        assert_eq!(env.owasp_id, "ASI03");

        let rug = classify_rule("mcp-rug-pull", None);
        assert_eq!(rug.severity, ImpactSeverity::Critical);
        assert_eq!(rug.owasp_id, "ASI04");

        let cb = classify_rule("circuit-breaker", None);
        assert_eq!(cb.severity, ImpactSeverity::Medium);
        assert_eq!(cb.owasp_id, "ASI08");

        let custom = classify_rule("custom-secret-guard", Some("blocks token exfil"));
        assert_eq!(custom.owasp_id, "ASI03");
        assert_eq!(custom.severity, ImpactSeverity::High);
    }

    #[test]
    fn posture_grade_reflects_health_and_caps_on_broken_audit_chain() {
        let clean = DoctorReport {
            pass: 8,
            warn: 0,
            fail: 0,
            checks: vec![],
            fixes: None,
            bom: None,
        };
        let a = assess_posture(&clean, true, 5);
        assert_eq!(a.grade, "A");
        assert_eq!(a.score, 100);

        let tampered = assess_posture(&clean, false, 0);
        assert_eq!(tampered.grade, "D");
        assert!(tampered.score <= 59);
        assert!(!tampered.recommendations.is_empty());

        let degraded = DoctorReport {
            pass: 5,
            warn: 2,
            fail: 1,
            checks: vec![CheckItem {
                check: "mode".to_string(),
                level: CheckLevel::Warn,
                detail: "mode is observe".to_string(),
                fix: Some("agent-gate mode enforce".to_string()),
            }],
            fixes: None,
            bom: None,
        };
        let c = assess_posture(&degraded, true, 0);
        assert_eq!(c.grade, "D");
        assert_eq!(c.score, 64);
    }
}
