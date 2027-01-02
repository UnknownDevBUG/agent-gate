//! Shell package-install command extractor and specifier parser (npm, PyPI, Cargo).

use std::path::Path;

use super::{Ecosystem, PackageRef};

/// Extract package install targets from a single shell command segment.
pub fn extract_install_packages(command: &str) -> Vec<PackageRef> {
    let tokens: Vec<String> = command
        .split_whitespace()
        .map(|s| s.trim_matches(|c| c == '\'' || c == '"').to_string())
        .filter(|s| !s.is_empty())
        .collect();
    if tokens.is_empty() {
        return Vec::new();
    }
    let cmd = Path::new(&tokens[0])
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(&tokens[0]);

    let (eco, start_idx, single_target) = match cmd {
        "npm" | "pnpm" | "yarn" | "bun" => {
            let Some(sub) = tokens.get(1).map(String::as_str) else {
                return Vec::new();
            };
            if matches!(sub, "i" | "install" | "add") {
                (Ecosystem::Npm, 2, false)
            } else {
                return Vec::new();
            }
        }
        "npx" | "bunx" => (Ecosystem::Npm, 1, true),
        "pip" | "pip3" => {
            if tokens.get(1).map(String::as_str) == Some("install") {
                (Ecosystem::PyPi, 2, false)
            } else {
                return Vec::new();
            }
        }
        "uv" => match (
            tokens.get(1).map(String::as_str),
            tokens.get(2).map(String::as_str),
        ) {
            (Some("pip"), Some("install")) => (Ecosystem::PyPi, 3, false),
            (Some("add"), _) => (Ecosystem::PyPi, 2, false),
            _ => return Vec::new(),
        },
        "uvx" => (Ecosystem::PyPi, 1, true),
        "cargo" => match tokens.get(1).map(String::as_str) {
            Some("install" | "add") => (Ecosystem::Cargo, 2, false),
            _ => return Vec::new(),
        },
        _ => return Vec::new(),
    };

    collect_package_args(eco, &tokens[start_idx..], single_target)
}

fn collect_package_args(eco: Ecosystem, args: &[String], single_target: bool) -> Vec<PackageRef> {
    const VALUE_FLAGS: &[&str] = &[
        "-r",
        "--requirement",
        "-c",
        "--constraint",
        "-e",
        "--editable",
        "-t",
        "--target",
        "--index-url",
        "-i",
        "--extra-index-url",
        "--registry",
        "--prefix",
        "--root",
        "--path",
        "--git",
        "--branch",
        "--tag",
        "--rev",
        "--version",
        "--features",
        "-p",
        "--package",
        "--python",
    ];
    let mut out = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let tok = &args[i];
        if tok == "--" || tok.starts_with([';', '|', '&']) {
            break;
        }
        if tok == "--git" {
            if let Some(url) = args.get(i + 1) {
                out.push(PackageRef {
                    ecosystem: eco,
                    name: url.clone(),
                    version: None,
                    direct_url: Some(url.clone()),
                });
            }
            i += 2;
            continue;
        }
        if VALUE_FLAGS.contains(&tok.as_str()) {
            i += 2;
            continue;
        }
        if tok.starts_with('-') {
            i += 1;
            continue;
        }
        if let Some(pkg) = parse_package_spec(eco, tok) {
            out.push(pkg);
            if single_target {
                break;
            }
        }
        i += 1;
    }
    out
}

pub fn parse_package_spec(eco: Ecosystem, raw: &str) -> Option<PackageRef> {
    let spec = raw.trim();
    if spec.is_empty()
        || spec == "."
        || spec.starts_with("./")
        || spec.starts_with("../")
        || spec.starts_with('/')
    {
        return None;
    }
    let lower = spec.to_ascii_lowercase();
    if lower.starts_with("http://")
        || lower.starts_with("https://")
        || lower.starts_with("git+")
        || lower.starts_with("git://")
        || lower.starts_with("github:")
        || lower.starts_with("ssh://")
        || lower.ends_with(".whl")
        || lower.ends_with(".tgz")
        || lower.ends_with(".tar.gz")
    {
        return Some(PackageRef {
            ecosystem: eco,
            name: spec.to_string(),
            version: None,
            direct_url: Some(spec.to_string()),
        });
    }

    let (name, version) = match eco {
        Ecosystem::Npm => split_npm_version(spec),
        Ecosystem::PyPi => split_pypi_version(spec),
        Ecosystem::Cargo => match spec.split_once('@') {
            Some((n, v)) => (n, Some(v.to_string())),
            None => (spec, None),
        },
    };
    let name = name.trim();
    if name.is_empty()
        || !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '@' | '/'))
    {
        return None;
    }
    Some(PackageRef {
        ecosystem: eco,
        name: name.to_string(),
        version: version.filter(|v| !v.is_empty()),
        direct_url: None,
    })
}

fn split_npm_version(spec: &str) -> (&str, Option<String>) {
    if let Some(rest) = spec.strip_prefix('@') {
        if let Some(slash) = rest.find('/') {
            let after_slash = &rest[slash + 1..];
            if let Some(at) = after_slash.find('@') {
                let split_at = 1 + slash + 1 + at;
                return (&spec[..split_at], Some(spec[split_at + 1..].to_string()));
            }
        }
        (spec, None)
    } else if let Some((n, v)) = spec.split_once('@') {
        (n, Some(v.to_string()))
    } else {
        (spec, None)
    }
}

fn split_pypi_version(spec: &str) -> (&str, Option<String>) {
    let base = spec.split('[').next().unwrap_or(spec);
    if let Some((n, v)) = base.split_once("==") {
        return (n, Some(v.to_string()));
    }
    for sep in [">=", "<=", "~=", "!=", ">", "<"] {
        if let Some((n, _)) = base.split_once(sep) {
            return (n, None);
        }
    }
    (base, None)
}
