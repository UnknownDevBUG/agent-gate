//! OS-level Kernel sandbox runner (`agent-gate sandbox -- <agent>`).
//!
//! Enforces a real OS boundary even if an agent bypasses hooks or runs `python3 -c` / `/bin/sh`:
//! - macOS: uses built-in `/usr/bin/sandbox-exec` (Seatbelt) - zero Docker, zero sudo.
//! - Linux: uses `bwrap` (Bubblewrap) when available.
//! - Windows: uses native AppContainer + Job Objects (zero Docker, zero admin).

mod linux;
mod macos;
mod windows;
#[cfg(target_os = "windows")]
mod windows_acl;
#[cfg(target_os = "windows")]
mod windows_win32;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::{bail, Context, Result};

use crate::audit;

pub(super) const DENIED_HOME_REL_PATHS: [&str; 8] = [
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
pub(super) const AGENT_STATE_REL_DIRS: [&str; 8] = [
    ".claude/projects",
    ".claude/todos",
    ".claude/debug",
    ".claude/statsig",
    ".claude/shell-snapshots",
    ".codex/sessions",
    ".codex/log",
    ".gemini/tmp",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(not(any(target_os = "macos", target_os = "windows")), allow(dead_code))]
pub enum NetworkMode {
    Unrestricted,
    NoNet,
    EgressPort(u16),
}

#[derive(Debug, Clone)]
pub struct SandboxOptions {
    pub no_net: bool,
    pub dry_run: bool,
    pub allow_write: Vec<PathBuf>,
    pub deny_read: Vec<PathBuf>,
    pub allow_hosts: Vec<String>,
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    pub audit_path: PathBuf,
}

pub fn run(policy_path: &Path, opts: &SandboxOptions, command: &[String]) -> Result<ExitCode> {
    if command.is_empty() {
        bail!("sandbox requires a command to execute, e.g. `agent-gate sandbox -- claude`");
    }
    if opts.no_net && !opts.allow_hosts.is_empty() {
        bail!("--no-net and --allow-host cannot be combined");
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
        macos::run(&cwd, &home, &policy_abs, opts, command)
    }

    #[cfg(target_os = "linux")]
    {
        linux::run(&cwd, &home, &policy_abs, opts, command)
    }

    #[cfg(target_os = "windows")]
    {
        windows::run(&cwd, &home, &policy_abs, opts, command)
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        let _ = (cwd, home, policy_abs, opts);
        bail!(
            "OS sandbox is supported on macOS (sandbox-exec), Linux (bwrap), and Windows (AppContainer + Job Objects)"
        )
    }
}

/// Recursively discover secret files inside the workspace (shared by Linux bwrap & Windows AppContainer).
pub(super) fn collect_workspace_secret_files(dir: &Path, depth: usize, out: &mut Vec<PathBuf>) {
    const MAX_DEPTH: usize = 8;
    const MAX_SECRET_FILES: usize = 256;
    use crate::catalog::SKIP_DIRS;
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

pub(super) fn is_workspace_secret_file(path: &Path) -> bool {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seatbelt_profile_denies_secrets_and_policy_writes() {
        let extra = vec![PathBuf::from("/tmp/extra-dir")];
        let extra_deny = vec![PathBuf::from("/Users/dev/Documents/keys")];
        let profile = macos::build_profile(
            Path::new("/tmp/work"),
            Path::new("/Users/dev"),
            Path::new("/tmp/work/agent-gate.yaml"),
            NetworkMode::NoNet,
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

        let egress_profile = macos::build_profile(
            Path::new("/tmp/work"),
            Path::new("/Users/dev"),
            Path::new("/tmp/work/agent-gate.yaml"),
            NetworkMode::EgressPort(49152),
            &[],
            &[],
        );
        assert!(egress_profile.contains("(deny network-outbound)"));
        assert!(egress_profile.contains("(allow network-outbound (remote ip \"localhost:49152\"))"));
        assert!(!egress_profile.contains("localhost:*"));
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

        let args = linux::build_bwrap_args(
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

    #[test]
    fn windows_plan_confines_writes_and_denies_secrets() {
        let dir = std::env::temp_dir().join(format!(
            "agent-gate-win-plan-{}-{}",
            audit::now_unix(),
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        let pol = dir.join("agent-gate.yaml");
        fs::write(&pol, "mode: enforce\n").unwrap();
        let env_live = dir.join(".env");
        let env_example = dir.join(".env.example");
        let key_file = dir.join("tls.key");
        fs::write(&env_live, "SECRET=live\n").unwrap();
        fs::write(&env_example, "SECRET=placeholder\n").unwrap();
        fs::write(&key_file, "PRIVATE\n").unwrap();

        let plan = windows::build_plan(
            &dir,
            &dir,
            &pol,
            NetworkMode::NoNet,
            &[],
            &[],
            &[dir.join("extra-secret")],
            &["cmd.exe".into(), "/C".into(), "echo hello world".into()],
        );
        let rendered = plan.format_dry_run();
        assert!(rendered.contains("AppContainer + Job Objects"));
        assert!(rendered.contains("KILL_ON_JOB_CLOSE"));
        assert!(rendered.contains("network: blocked (0 AppContainer network capabilities)"));
        assert!(plan.deny_read_paths.iter().any(|p| p.ends_with(".env")));
        assert!(plan.deny_read_paths.iter().any(|p| p.ends_with("tls.key")));
        assert!(plan.deny_read_paths.iter().any(|p| p.ends_with(".ssh")));
        assert!(!plan
            .deny_read_paths
            .iter()
            .any(|p| p.ends_with(".env.example")));
        assert!(plan
            .deny_write_paths
            .iter()
            .any(|p| p.ends_with("agent-gate.yaml")));
        assert_eq!(
            windows::quote_windows_cmdline(&[
                "cmd.exe".into(),
                "/C".into(),
                "echo \"hi\" there".into()
            ]),
            "cmd.exe /C \"echo \\\"hi\\\" there\""
        );
        assert_eq!(
            windows::strip_verbatim_prefix(Path::new(r"\\?\C:\Users\dev\repo")),
            PathBuf::from(r"C:\Users\dev\repo")
        );

        let env_block = windows::build_unicode_env_block(
            vec![
                ("Path".into(), "C:\\Windows".into()),
                ("temp".into(), "old".into()),
            ],
            &[("TEMP", "new".into()), ("AGENT_GATE_SANDBOX", "1".into())],
        );
        let decoded = String::from_utf16_lossy(&env_block);
        assert!(decoded.contains("AGENT_GATE_SANDBOX=1\0"));
        assert!(decoded.contains("TEMP=new\0"));
        assert!(!decoded.contains("temp=old\0"));
        assert!(decoded.ends_with("\0\0"));

        let _ = fs::remove_dir_all(&dir);
    }
}
