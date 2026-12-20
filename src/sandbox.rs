//! OS-level Kernel sandbox runner (`agent-gate sandbox -- <agent>`).
//!
//! Enforces a real OS boundary even if an agent bypasses hooks or runs `python3 -c` / `/bin/sh`:
//! - macOS: uses built-in `/usr/bin/sandbox-exec` (Seatbelt) — zero Docker, zero sudo.
//! - Linux: uses `bwrap` (Bubblewrap) when available.
//!
//! Blocks reads of sensitive user credential dirs (`~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.kube`,
//! `~/.config/gh`, `~/.netrc`), restricts writes to the current workspace + temp/cache paths,
//! prevents tampering with `agent-gate.yaml`, and supports `--no-net` for offline isolation.

use std::fs;
use std::path::{Path, PathBuf};
#[cfg(any(target_os = "macos", target_os = "linux"))]
use std::process::Command as ProcessCommand;
use std::process::ExitCode;

use anyhow::{bail, Context, Result};

use crate::audit;
#[cfg(any(target_os = "macos", target_os = "linux"))]
use crate::shell;

const DENIED_HOME_REL_PATHS: [&str; 8] = [
    ".ssh",
    ".aws",
    ".gnupg",
    ".kube",
    ".config/gh",
    ".netrc",
    ".npmrc",
    ".pypirc",
];

/// Agent runtime session directories allowed for write inside the sandbox so interactive
/// agents (`claude`, `codex`, `gemini`) can persist transcripts/state without opening hooks.
const AGENT_STATE_REL_DIRS: [&str; 8] = [
    ".claude/projects",
    ".claude/todos",
    ".claude/debug",
    ".claude/statsig",
    ".claude/shell-snapshots",
    ".codex/sessions",
    ".codex/log",
    ".gemini/tmp",
];

#[derive(Debug, Clone)]
pub struct SandboxOptions {
    pub no_net: bool,
    pub dry_run: bool,
    pub allow_write: Vec<PathBuf>,
    pub deny_read: Vec<PathBuf>,
}

pub fn run(policy_path: &Path, opts: &SandboxOptions, command: &[String]) -> Result<ExitCode> {
    if command.is_empty() {
        bail!("sandbox requires a command to execute, e.g. `agent-gate sandbox -- claude`");
    }
    let cwd = std::env::current_dir().context("cannot determine current working directory")?;
    let home = audit::home_dir().unwrap_or_else(|| cwd.clone());
    let policy_abs = if policy_path.exists() {
        fs::canonicalize(policy_path).unwrap_or_else(|_| policy_path.to_path_buf())
    } else {
        policy_path.to_path_buf()
    };

    #[cfg(target_os = "macos")]
    {
        let profile = build_macos_seatbelt_profile(
            &cwd,
            &home,
            &policy_abs,
            opts.no_net,
            &opts.allow_write,
            &opts.deny_read,
        );
        if opts.dry_run {
            println!("{profile}");
            return Ok(ExitCode::SUCCESS);
        }
        run_macos_seatbelt(&profile, &policy_abs, command)
    }

    #[cfg(target_os = "linux")]
    {
        let args = build_linux_bwrap_args(
            &cwd,
            &home,
            &policy_abs,
            opts.no_net,
            &opts.allow_write,
            &opts.deny_read,
            command,
        );
        if opts.dry_run {
            println!("bwrap {}", args.join(" "));
            return Ok(ExitCode::SUCCESS);
        }
        run_linux_bwrap(&args, &policy_abs, command)
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = (cwd, home, policy_abs, opts);
        bail!("OS sandbox is currently supported on macOS (sandbox-exec) and Linux (bwrap)")
    }
}

/// Build a macOS Seatbelt (SBPL) profile enforcing credential read isolation,
/// workspace-bounded writes, policy tamper protection, and optional `--no-net`.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub fn build_macos_seatbelt_profile(
    cwd: &Path,
    home: &Path,
    policy_path: &Path,
    no_net: bool,
    extra_allow_write: &[PathBuf],
    extra_deny_read: &[PathBuf],
) -> String {
    let cwd_real = fs::canonicalize(cwd).unwrap_or_else(|_| cwd.to_path_buf());
    let home_real = fs::canonicalize(home).unwrap_or_else(|_| home.to_path_buf());
    let policy_real = fs::canonicalize(policy_path).unwrap_or_else(|_| policy_path.to_path_buf());

    let mut lines = vec![
        "(version 1)".to_string(),
        "(allow default)".to_string(),
        ";; Deny kernel-level reads to sensitive user credential directories.".to_string(),
    ];
    for rel in DENIED_HOME_REL_PATHS {
        let p = home_real.join(rel);
        lines.push(format!(
            "(deny file-read* (subpath \"{}\"))",
            sbpl_escape(&p)
        ));
        lines.push(format!(
            "(deny file-read* (literal \"{}\"))",
            sbpl_escape(&p)
        ));
    }
    for extra in extra_deny_read {
        let resolved = audit::resolve_path(extra);
        let real = fs::canonicalize(&resolved).unwrap_or(resolved);
        lines.push(format!(
            "(deny file-read* (subpath \"{}\"))",
            sbpl_escape(&real)
        ));
        lines.push(format!(
            "(deny file-read* (literal \"{}\"))",
            sbpl_escape(&real)
        ));
    }

    // Deny kernel-level reads to live `.env` and private key files inside `$PWD`
    // (scoped strictly to `$PWD` so system CA bundles like `/etc/ssl/cert.pem` keep working).
    let cwd_re = sbpl_regex_escape(&cwd_real);
    lines.push(
        ";; Deny kernel-level reads to workspace secret files (.env, private keys); allow templates."
            .to_string(),
    );
    lines.push(format!(
        "(deny file-read* (regex #\"^{cwd_re}/(.*/)?\\.env(\\.[^/]+)?$\"))"
    ));
    lines.push(format!(
        "(allow file-read* (regex #\"^{cwd_re}/(.*/)?\\.env\\.(example|sample|template)$\"))"
    ));
    lines.push(format!(
        "(deny file-read* (regex #\"^{cwd_re}/(.*/)?(id_(rsa|ed25519|ecdsa|dsa)|credentials\\.json|\\.npmrc|\\.pypirc|.*\\.(key|p12|pfx))$\"))"
    ));

    lines.push(
        ";; Restrict filesystem writes to workspace, temp, and agent runtime state.".to_string(),
    );
    lines.push("(deny file-write*)".to_string());
    let mut allow_dirs = vec![
        cwd_real.clone(),
        PathBuf::from("/tmp"),
        PathBuf::from("/private/tmp"),
        PathBuf::from("/private/var/folders"),
        PathBuf::from("/dev"),
        home_real.join(".local/share/agent-gate"),
        home_real.join(".cache"),
    ];
    for rel in AGENT_STATE_REL_DIRS {
        allow_dirs.push(home_real.join(rel));
    }
    for extra in extra_allow_write {
        let resolved = audit::resolve_path(extra);
        let real = fs::canonicalize(&resolved).unwrap_or(resolved);
        allow_dirs.push(real);
    }
    for allow_dir in allow_dirs {
        lines.push(format!(
            "(allow file-write* (subpath \"{}\"))",
            sbpl_escape(&allow_dir)
        ));
    }
    if let Ok(tmpdir) = std::env::var("TMPDIR") {
        let p = PathBuf::from(tmpdir);
        let real = fs::canonicalize(&p).unwrap_or(p);
        lines.push(format!(
            "(allow file-write* (subpath \"{}\"))",
            sbpl_escape(&real)
        ));
    }

    // Explicitly deny writing the active policy file, shell-wrapper shim, and agent hook configs (last rule wins).
    lines.push(
        ";; Prevent modifying active policy, shell-wrapper, or agent hook configs inside sandbox."
            .to_string(),
    );
    lines.push(format!(
        "(deny file-write* (literal \"{}\"))",
        sbpl_escape(&policy_real)
    ));
    let shell_wrapper = home_real.join(".local/share/agent-gate/shell-wrapper");
    lines.push(format!(
        "(deny file-write* (literal \"{}\"))",
        sbpl_escape(&shell_wrapper)
    ));
    for rel in crate::connectors::PROTECTED_HOOK_REL_FILES {
        let p = home_real.join(rel);
        lines.push(format!(
            "(deny file-write* (literal \"{}\"))",
            sbpl_escape(&p)
        ));
    }

    if no_net {
        lines.push(
            ";; Offline mode: block outbound network connections (allow localhost remote only)."
                .to_string(),
        );
        lines.push("(deny network-outbound)".to_string());
        lines.push("(allow network-outbound (remote ip \"localhost:*\"))".to_string());
    }

    lines.join("\n") + "\n"
}

#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn sbpl_escape(path: &Path) -> String {
    path.to_string_lossy()
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
}

#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn sbpl_regex_escape(path: &Path) -> String {
    let raw = path.to_string_lossy().replace('\\', "/");
    let mut out = String::with_capacity(raw.len());
    for ch in raw.trim_end_matches('/').chars() {
        if matches!(
            ch,
            '.' | '+' | '*' | '?' | '(' | ')' | '[' | ']' | '{' | '}' | '^' | '$' | '|' | '\\'
        ) {
            out.push('\\');
        }
        if ch == '"' {
            out.push_str("\\\"");
        } else {
            out.push(ch);
        }
    }
    out
}

/// Build `bwrap` (Bubblewrap) arguments for Linux OS-level sandboxing.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub fn build_linux_bwrap_args(
    cwd: &Path,
    home: &Path,
    policy_path: &Path,
    no_net: bool,
    extra_allow_write: &[PathBuf],
    extra_deny_read: &[PathBuf],
    command: &[String],
) -> Vec<String> {
    let mut args = vec![
        "--die-with-parent".to_string(),
        "--ro-bind".to_string(),
        "/".to_string(),
        "/".to_string(),
        "--dev".to_string(),
        "/dev".to_string(),
        "--proc".to_string(),
        "/proc".to_string(),
        "--tmpfs".to_string(),
        "/tmp".to_string(),
        "--bind".to_string(),
        cwd.to_string_lossy().into_owned(),
        cwd.to_string_lossy().into_owned(),
    ];
    let audit_dir = home.join(".local/share/agent-gate");
    if audit_dir.exists() {
        let s = audit_dir.to_string_lossy().into_owned();
        args.extend(["--bind".to_string(), s.clone(), s]);
    }
    for rel in AGENT_STATE_REL_DIRS {
        let dir = home.join(rel);
        if dir.exists() {
            let s = dir.to_string_lossy().into_owned();
            args.extend(["--bind".to_string(), s.clone(), s]);
        }
    }
    for extra in extra_allow_write {
        let resolved = audit::resolve_path(extra);
        if resolved.exists() {
            let s = resolved.to_string_lossy().into_owned();
            args.extend(["--bind".to_string(), s.clone(), s]);
        }
    }
    for rel in DENIED_HOME_REL_PATHS {
        mask_bwrap_path(&mut args, &home.join(rel));
    }
    for extra in extra_deny_read {
        let resolved = audit::resolve_path(extra);
        mask_bwrap_path(&mut args, &resolved);
    }
    // Recursively mask live workspace secret files (`.env`, private keys, credentials) inside `$PWD`,
    // bounded by depth/count and never following directory symlinks.
    let mut secret_files = Vec::new();
    collect_workspace_secret_files(cwd, 0, &mut secret_files);
    for p in secret_files {
        mask_bwrap_path(&mut args, &p);
    }
    if policy_path.exists() {
        let p = policy_path.to_string_lossy().into_owned();
        args.extend(["--ro-bind".to_string(), p.clone(), p]);
    }
    let shell_wrapper = home.join(".local/share/agent-gate/shell-wrapper");
    if shell_wrapper.exists() {
        let s = shell_wrapper.to_string_lossy().into_owned();
        args.extend(["--ro-bind".to_string(), s.clone(), s]);
    }
    for rel in crate::connectors::PROTECTED_HOOK_REL_FILES {
        let p = home.join(rel);
        if p.exists() {
            let s = p.to_string_lossy().into_owned();
            args.extend(["--ro-bind".to_string(), s.clone(), s]);
        }
    }
    if no_net {
        args.push("--unshare-net".to_string());
    }
    args.push("--".to_string());
    args.extend(command.iter().cloned());
    args
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn collect_workspace_secret_files(dir: &Path, depth: usize, out: &mut Vec<PathBuf>) {
    const MAX_DEPTH: usize = 8;
    const MAX_SECRET_FILES: usize = 256;
    const SKIP_DIRS: &[&str] = &[
        ".git",
        "node_modules",
        "target",
        "vendor",
        ".venv",
        "venv",
        "dist",
        "build",
    ];
    if depth > MAX_DEPTH || out.len() >= MAX_SECRET_FILES {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut sorted: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
    sorted.sort();
    for p in sorted {
        if out.len() >= MAX_SECRET_FILES {
            break;
        }
        let Ok(meta) = fs::symlink_metadata(&p) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            // Mask secret-named symlinks without recursing into symlinked directories.
            if is_workspace_secret_file(&p) {
                out.push(p);
            }
            continue;
        }
        if meta.is_dir() {
            let name = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
            if !SKIP_DIRS.contains(&name) {
                collect_workspace_secret_files(&p, depth + 1, out);
            }
        } else if meta.is_file() && is_workspace_secret_file(&p) {
            out.push(p);
        }
    }
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn mask_bwrap_path(args: &mut Vec<String>, p: &Path) {
    if p.is_dir() {
        args.extend(["--tmpfs".to_string(), p.to_string_lossy().into_owned()]);
    } else if p.exists() {
        args.extend([
            "--ro-bind".to_string(),
            "/dev/null".to_string(),
            p.to_string_lossy().into_owned(),
        ]);
    }
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn is_workspace_secret_file(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
        return false;
    };
    let lower = name.to_ascii_lowercase();
    if lower == ".env" || lower.starts_with(".env.") {
        return !matches!(
            lower.as_str(),
            ".env.example" | ".env.sample" | ".env.template"
        );
    }
    matches!(
        lower.as_str(),
        "id_rsa" | "id_ed25519" | "id_ecdsa" | "id_dsa" | "credentials.json" | ".npmrc" | ".pypirc"
    ) || lower.ends_with(".key")
        || lower.ends_with(".p12")
        || lower.ends_with(".pfx")
}

#[cfg(target_os = "macos")]
fn run_macos_seatbelt(profile: &str, policy_abs: &Path, command: &[String]) -> Result<ExitCode> {
    let wrapped_agent = std::env::var("AGENT_GATE_AGENT")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| shell::wrapped_agent_name(&command[0]));
    let status = ProcessCommand::new("/usr/bin/sandbox-exec")
        .arg("-p")
        .arg(profile)
        .args(command)
        .env("AGENT_GATE_POLICY", policy_abs)
        .env("AGENT_GATE_AGENT", &wrapped_agent)
        .env("AGENT_GATE_SANDBOX", "1")
        .status()
        .with_context(|| format!("cannot launch /usr/bin/sandbox-exec for {}", command[0]))?;
    Ok(ExitCode::from(status.code().unwrap_or(1) as u8))
}

#[cfg(target_os = "linux")]
fn run_linux_bwrap(args: &[String], policy_abs: &Path, command: &[String]) -> Result<ExitCode> {
    let wrapped_agent = std::env::var("AGENT_GATE_AGENT")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| shell::wrapped_agent_name(&command[0]));
    let status = ProcessCommand::new("bwrap")
        .args(args)
        .env("AGENT_GATE_POLICY", policy_abs)
        .env("AGENT_GATE_AGENT", &wrapped_agent)
        .env("AGENT_GATE_SANDBOX", "1")
        .status()
        .context("cannot launch `bwrap` (install bubblewrap, e.g. `apt install bubblewrap`)")?;
    Ok(ExitCode::from(status.code().unwrap_or(1) as u8))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seatbelt_profile_denies_secrets_and_policy_writes() {
        let extra = vec![PathBuf::from("/tmp/extra-dir")];
        let extra_deny = vec![PathBuf::from("/Users/dev/Documents/keys")];
        let profile = build_macos_seatbelt_profile(
            Path::new("/tmp/work"),
            Path::new("/Users/dev"),
            Path::new("/tmp/work/agent-gate.yaml"),
            true,
            &extra,
            &extra_deny,
        );
        // Compare path-separator-agnostically so the unit test also passes on Windows CI.
        let normalized = profile.replace("\\\\", "/");
        assert!(normalized.contains("(deny file-read* (subpath \"/Users/dev/.ssh\"))"));
        assert!(normalized.contains("(deny file-read* (subpath \"/Users/dev/.aws\"))"));
        assert!(normalized.contains("(deny file-read* (subpath \"/Users/dev/Documents/keys\"))"));
        assert!(profile.contains("\\.env(\\.[^/]+)?$"));
        assert!(profile.contains("\\.env\\.(example|sample|template)$"));
        assert!(
            normalized.contains("(allow file-write* (subpath \"/Users/dev/.claude/projects\"))")
        );
        assert!(normalized
            .contains("(deny file-write* (literal \"/Users/dev/.claude/settings.json\"))"));
        assert!(normalized.contains(
            "(deny file-write* (literal \"/Users/dev/.local/share/agent-gate/shell-wrapper\"))"
        ));
        assert!(normalized.contains("/tmp/extra-dir"));
        assert!(profile.contains("(deny file-write*)"));
        assert!(profile.contains("agent-gate.yaml"));
        assert!(profile.contains("(deny network-outbound)"));
        assert!(profile.contains("(allow network-outbound (remote ip \"localhost:*\"))"));
    }

    #[test]
    fn linux_bwrap_args_mask_secrets_and_support_no_net() {
        let dir = std::env::temp_dir().join(format!(
            "agent-gate-bwrap-{}-{}",
            audit::now_unix(),
            std::process::id()
        ));
        let ssh = dir.join(".ssh");
        fs::create_dir_all(&ssh).unwrap();
        let pol = dir.join("agent-gate.yaml");
        fs::write(&pol, "mode: enforce\n").unwrap();
        let env_live = dir.join(".env");
        let env_example = dir.join(".env.example");
        let nested_dir = dir.join("services").join("api");
        fs::create_dir_all(&nested_dir).unwrap();
        let nested_env = nested_dir.join(".env.production");
        let nested_key = nested_dir.join("prod.key");
        fs::write(&env_live, "SECRET=1\n").unwrap();
        fs::write(&env_example, "SECRET=placeholder\n").unwrap();
        fs::write(&nested_env, "SECRET=nested\n").unwrap();
        fs::write(&nested_key, "KEYDATA\n").unwrap();

        let args = build_linux_bwrap_args(
            &dir,
            &dir,
            &pol,
            true,
            &[],
            &[],
            &[
                "python3".to_string(),
                "-c".to_string(),
                "print(1)".to_string(),
            ],
        );
        assert!(args.contains(&"--unshare-net".to_string()));
        assert!(args.contains(&"--ro-bind".to_string()));
        assert!(args.contains(&ssh.to_string_lossy().into_owned()));
        assert!(args.contains(&env_live.to_string_lossy().into_owned()));
        assert!(args.contains(&nested_env.to_string_lossy().into_owned()));
        assert!(args.contains(&nested_key.to_string_lossy().into_owned()));
        assert!(!args.contains(&env_example.to_string_lossy().into_owned()));
        let _ = fs::remove_dir_all(&dir);
    }
}
