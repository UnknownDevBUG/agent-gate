//! OS-level read-only / immutable file lock for `agent-gate.yaml` and hook configs.
//!
//! Prevents AI agents or rogue scripts from tampering with policy files even if they
//! bypass hooks. Uses macOS `chflags uchg` (with `chmod 0444` fallback), Unix `chmod 0444`,
//! or Windows read-only attributes without requiring `sudo`.

use std::fs;
use std::path::{Path, PathBuf};
#[cfg(target_os = "macos")]
use std::process::Command;

use anyhow::{bail, Context, Result};

use crate::config::Config;
use crate::connectors;

#[cfg(target_os = "macos")]
const UF_IMMUTABLE: u32 = 0x0000_0002;

/// Return true if `path` is currently locked (immutable flag on macOS or read-only permissions).
pub fn is_locked(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    #[cfg(target_os = "macos")]
    {
        use std::os::macos::fs::MetadataExt;
        if (meta.st_flags() & UF_IMMUTABLE) != 0 {
            return true;
        }
    }
    meta.permissions().readonly()
}

/// Lock `policy_path` (and optionally all existing hook configs with `all = true`).
pub fn run_lock(policy_path: &Path, config: Option<&Config>, all: bool) -> Result<()> {
    let targets = collect_targets(policy_path, config, all)?;
    for path in &targets {
        lock_file(path)?;
        println!("locked: {}", path.display());
    }
    println!(
        "agent-gate: locked {} file(s). Run `agent-gate unlock{}` before editing.",
        targets.len(),
        if all { " --all" } else { "" }
    );
    Ok(())
}

/// Unlock `policy_path` (and optionally all existing hook configs with `all = true`).
pub fn run_unlock(policy_path: &Path, config: Option<&Config>, all: bool) -> Result<()> {
    let targets = collect_targets(policy_path, config, all)?;
    for path in &targets {
        unlock_file(path)?;
        println!("unlocked: {}", path.display());
    }
    println!("agent-gate: unlocked {} file(s).", targets.len());
    Ok(())
}

fn collect_targets(policy_path: &Path, config: Option<&Config>, all: bool) -> Result<Vec<PathBuf>> {
    if !policy_path.exists() {
        bail!(
            "policy file {} not found (run `agent-gate setup` or `agent-gate init` first)",
            policy_path.display()
        );
    }
    let mut targets = vec![policy_path.to_path_buf()];
    if all {
        for hook_path in connectors::hook_config_paths(config) {
            if !targets.contains(&hook_path) {
                targets.push(hook_path);
            }
        }
    }
    Ok(targets)
}

pub fn lock_file(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o444))
            .with_context(|| format!("cannot chmod 0444 {}", path.display()))?;
    }
    #[cfg(not(unix))]
    {
        let mut perms = fs::metadata(path)?.permissions();
        perms.set_readonly(true);
        fs::set_permissions(path, perms)?;
    }
    #[cfg(target_os = "macos")]
    {
        // Best-effort user immutable flag (succeeds without sudo on APFS/HFS+).
        let _ = Command::new("chflags").arg("uchg").arg(path).status();
    }
    Ok(())
}

pub fn unlock_file(path: &Path) -> Result<()> {
    #[cfg(target_os = "macos")]
    {
        let _ = Command::new("chflags").arg("nouchg").arg(path).status();
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o644))
            .with_context(|| format!("cannot chmod 0644 {}", path.display()))?;
    }
    #[cfg(not(unix))]
    {
        let mut perms = fs::metadata(path)?.permissions();
        perms.set_readonly(false);
        fs::set_permissions(path, perms)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::now_unix;

    #[test]
    fn lock_and_unlock_roundtrip_blocks_writes() {
        let path = std::env::temp_dir().join(format!(
            "agent-gate-lock-{}-{}.yaml",
            now_unix(),
            std::process::id()
        ));
        fs::write(&path, "mode: enforce\n").unwrap();
        assert!(!is_locked(&path));

        lock_file(&path).unwrap();
        assert!(is_locked(&path));
        assert!(fs::write(&path, "mode: observe\n").is_err());

        unlock_file(&path).unwrap();
        assert!(!is_locked(&path));
        fs::write(&path, "mode: observe\n").unwrap();

        let _ = fs::remove_file(&path);
    }
}
