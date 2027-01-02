//! Static dependency manifest & build-hook scanner for `agent-gate scan-repo`.
//!
//! Inspects `package.json`, `setup.py`, `pyproject.toml`, and `build.rs` for
//! install-time code execution, direct URL/git dependencies, and suspicious
//! network/shell calls that execute silently when an AI runs install/build.

use std::fs;
use std::path::Path;

use serde_json::Value;

use super::{Finding, Severity, MAX_FILE_BYTES};

const SUSPICIOUS_INSTALL_PATTERNS: &[&str] = &[
    "curl ",
    "wget ",
    "http://",
    "https://",
    "bash -c",
    "sh -c",
    "base64",
    "eval(",
    "exec(",
    "child_process",
    "subprocess",
    "os.system",
    "urllib",
    "requests.",
    "tcpstream",
    "command::new",
    "~/.ssh",
    ".env",
];

/// Inspect all supported dependency/build manifests at the repository root.
pub(super) fn inspect_repo_manifests(
    repo_dir: &Path,
    checked: &mut usize,
    findings: &mut Vec<Finding>,
) {
    let pkg = repo_dir.join("package.json");
    if pkg.is_file() {
        *checked += 1;
        inspect_package_json(&pkg, findings);
    }
    let setup_py = repo_dir.join("setup.py");
    if setup_py.is_file() {
        *checked += 1;
        inspect_setup_py(&setup_py, findings);
    }
    let pyproject = repo_dir.join("pyproject.toml");
    if pyproject.is_file() {
        *checked += 1;
        inspect_pyproject_toml(&pyproject, findings);
    }
    let build_rs = repo_dir.join("build.rs");
    if build_rs.is_file() {
        *checked += 1;
        inspect_build_rs(&build_rs, findings);
    }
}

fn read_bounded(path: &Path) -> Option<String> {
    let meta = fs::metadata(path).ok()?;
    if !meta.is_file() || meta.len() > MAX_FILE_BYTES {
        return None;
    }
    fs::read_to_string(path).ok()
}

fn has_suspicious_exec(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    SUSPICIOUS_INSTALL_PATTERNS
        .iter()
        .any(|pat| lower.contains(pat))
}

pub(super) fn inspect_package_json(path: &Path, findings: &mut Vec<Finding>) {
    let Some(text) = read_bounded(path) else {
        return;
    };
    let Ok(root) = serde_json::from_str::<Value>(&text) else {
        return;
    };
    if let Some(scripts) = root.get("scripts").and_then(Value::as_object) {
        for hook_name in ["preinstall", "install", "postinstall", "prepare"] {
            if let Some(cmd) = scripts.get(hook_name).and_then(Value::as_str) {
                let high = has_suspicious_exec(cmd);
                findings.push(Finding {
                    file: path.to_path_buf(),
                    line: 1,
                    severity: if high { Severity::High } else { Severity::Medium },
                    rule: "repo-npm-lifecycle-script".to_string(),
                    message: if high {
                        format!(
                            "package.json '{hook_name}' executes suspicious shell/network command during install"
                        )
                    } else {
                        format!(
                            "package.json defines '{hook_name}' script (executes during npm/pnpm install)"
                        )
                    },
                });
            }
        }
    }
    for section in ["dependencies", "devDependencies", "optionalDependencies"] {
        let Some(deps) = root.get(section).and_then(Value::as_object) else {
            continue;
        };
        for (name, spec) in deps {
            let Some(val) = spec.as_str() else { continue };
            let lower = val.to_ascii_lowercase();
            if lower.starts_with("http://")
                || lower.starts_with("https://")
                || lower.starts_with("git+")
                || lower.starts_with("git://")
                || lower.starts_with("github:")
            {
                findings.push(Finding {
                    file: path.to_path_buf(),
                    line: 1,
                    severity: Severity::Medium,
                    rule: "repo-direct-url-dep".to_string(),
                    message: format!(
                        "package.json {section} '{name}' pulls directly from unverified URL/VCS '{val}'"
                    ),
                });
            }
        }
    }
}

fn inspect_setup_py(path: &Path, findings: &mut Vec<Finding>) {
    let Some(text) = read_bounded(path) else {
        return;
    };
    if has_suspicious_exec(&text) {
        findings.push(Finding {
            file: path.to_path_buf(),
            line: 1,
            severity: Severity::High,
            rule: "repo-python-setup-exec".to_string(),
            message: "setup.py contains network, shell, or credential access that runs during pip install"
                .to_string(),
        });
    }
}

fn inspect_pyproject_toml(path: &Path, findings: &mut Vec<Finding>) {
    let Some(text) = read_bounded(path) else {
        return;
    };
    let lower = text.to_ascii_lowercase();
    for (idx, line) in lower.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.starts_with('#') {
            continue;
        }
        if (trimmed.contains("git+")
            || trimmed.contains(" @ http://")
            || trimmed.contains(" @ https://"))
            && !trimmed.starts_with("homepage")
            && !trimmed.starts_with("repository")
            && !trimmed.starts_with("documentation")
        {
            findings.push(Finding {
                file: path.to_path_buf(),
                line: idx + 1,
                severity: Severity::Medium,
                rule: "repo-direct-url-dep".to_string(),
                message: "pyproject.toml references a direct URL or git dependency".to_string(),
            });
            break;
        }
    }
}

fn inspect_build_rs(path: &Path, findings: &mut Vec<Finding>) {
    let Some(text) = read_bounded(path) else {
        return;
    };
    let lower = text.to_ascii_lowercase();
    let risky = [
        "curl",
        "wget",
        "http://",
        "https://",
        "tcpstream",
        ".ssh",
        ".env",
    ]
    .iter()
    .any(|p| lower.contains(p));
    if risky {
        findings.push(Finding {
            file: path.to_path_buf(),
            line: 1,
            severity: Severity::High,
            rule: "repo-cargo-build-script".to_string(),
            message: "build.rs references network endpoints or sensitive paths during cargo build"
                .to_string(),
        });
    }
}
