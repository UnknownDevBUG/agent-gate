//! OS-level Kernel sandbox runner (`agent-gate sandbox -- <agent>`).
//!
//! Enforces a real OS boundary even if an agent bypasses hooks or runs `python3 -c` / `/bin/sh`:
//! - macOS: uses built-in `/usr/bin/sandbox-exec` (Seatbelt) — zero Docker, zero sudo.
//! - Linux: uses `bwrap` (Bubblewrap) when available.

mod linux;
mod macos;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::{bail, Context, Result};

use crate::audit;

#[cfg_attr(not(any(target_os = "macos", target_os = "linux")), allow(dead_code))]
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
#[cfg_attr(not(any(target_os = "macos", target_os = "linux")), allow(dead_code))]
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
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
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

    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = (cwd, home, policy_abs, opts);
        bail!("OS sandbox is currently supported on macOS (sandbox-exec) and Linux (bwrap)")
    }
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
}
