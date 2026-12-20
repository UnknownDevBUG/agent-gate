//! Best-effort shell wrapper (`wrap` + `shell` shim).
//!
//! Sets `SHELL` for the child agent process so shell invocations via `$SHELL -c`
//! pass through the policy before exec'ing the real shell.

use std::path::Path;
use std::process::{Command as ProcessCommand, ExitCode};

use anyhow::{Context, Result};

use crate::config::{Action, Mode};
use crate::policy::CompiledPolicy;
use crate::{alerts, audit};

/// Extract the command string passed to `-c` (handling combined flags like `-lc`,
/// separate flags like `-x -c`, long flags like `--norc`, and `--` termination).
pub fn shell_command_from_args(args: &[String]) -> Option<String> {
    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        if arg == "--" {
            return None;
        }
        if arg.starts_with("--") {
            i += 1;
            continue;
        }
        if arg == "-o" || arg == "+o" {
            i += 2;
            continue;
        }
        if arg.starts_with('-') && arg.len() > 1 {
            if arg[1..].contains('c') {
                return args.get(i + 1).cloned();
            }
            i += 1;
            continue;
        }
        // First non-option token is a script path, not `-c`.
        return None;
    }
    None
}

pub fn shell_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

pub fn run_wrap(policy_path: &Path, command: &[String]) -> Result<ExitCode> {
    let exe = std::env::current_exe().context("cannot resolve agent-gate binary path")?;
    let wrapper = audit::resolve_path(Path::new("~/.local/share/agent-gate/shell-wrapper"));
    if let Some(parent) = wrapper.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let script = format!(
        "#!/bin/sh\nexec {} shell \"$@\"\n",
        shell_quote(&exe.to_string_lossy())
    );
    std::fs::write(&wrapper, script)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&wrapper, std::fs::Permissions::from_mode(0o755))?;
    }

    // Prevent infinite recursion if `agent-gate wrap` is invoked inside an already-wrapped shell.
    let current_shell = std::env::var("SHELL").unwrap_or_else(|_| "/bin/sh".to_string());
    let real_shell = if Path::new(&current_shell) == wrapper {
        std::env::var("AGENT_GATE_REAL_SHELL")
            .ok()
            .filter(|s| Path::new(s) != wrapper && !s.is_empty())
            .unwrap_or_else(|| "/bin/sh".to_string())
    } else {
        current_shell
    };

    let policy_abs = if policy_path.exists() {
        std::fs::canonicalize(policy_path).unwrap_or_else(|_| policy_path.to_path_buf())
    } else {
        policy_path.to_path_buf()
    };
    let wrapped_agent = std::env::var("AGENT_GATE_AGENT")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| wrapped_agent_name(&command[0]));
    let status = ProcessCommand::new(&command[0])
        .args(&command[1..])
        .env("SHELL", &wrapper)
        .env("AGENT_GATE_REAL_SHELL", &real_shell)
        .env("AGENT_GATE_POLICY", &policy_abs)
        .env("AGENT_GATE_AGENT", &wrapped_agent)
        .status()
        .with_context(|| format!("cannot start agent command: {}", command[0]))?;
    Ok(ExitCode::from(status.code().unwrap_or(1) as u8))
}

/// Derive a clean agent identifier from the wrapped executable path (e.g. `/usr/bin/aider` -> `aider`).
pub fn wrapped_agent_name(program: &str) -> String {
    Path::new(program)
        .file_name()
        .and_then(|n| n.to_str())
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "shell-wrap".to_string())
}

pub fn run_shell(policy_path: &Path, args: &[String]) -> Result<ExitCode> {
    let config = match crate::load_config(policy_path) {
        Ok(config) => config,
        Err(err) => {
            eprintln!("agent-gate: shell blocked (fail closed): {err:#}");
            return Ok(ExitCode::from(2));
        }
    };
    let compiled = match CompiledPolicy::compile(&config.rules) {
        Ok(compiled) => compiled,
        Err(err) => {
            eprintln!("agent-gate: shell blocked (fail closed): {err:#}");
            return Ok(ExitCode::from(2));
        }
    };

    if let Some(command) = shell_command_from_args(args) {
        let started = std::time::Instant::now();
        let evaluation =
            crate::evaluate_command(&config, &compiled, policy_path, &command, Some("shell"));
        let elapsed_ms = started.elapsed().as_millis() as u64;
        let agent_name = std::env::var("AGENT_GATE_AGENT")
            .ok()
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "shell-wrap".to_string());
        let record = audit::Record {
            ts: audit::now_unix(),
            action: evaluation.action.as_str().to_string(),
            mode: config.mode.as_str().to_string(),
            source: Some("shell".to_string()),
            agent: Some(agent_name),
            tool: Some("shell".to_string()),
            latency_ms: Some(elapsed_ms),
            rule: evaluation.rule.clone(),
            reason: evaluation.reason.clone(),
            command: Some(audit::redact(&command)),
        };
        if let Err(err) = audit::append(&config.audit, &record) {
            eprintln!("agent-gate: warning: failed to write audit log: {err:#}");
        }
        alerts::notify(
            config.alerts.as_ref().and_then(|a| a.webhook.as_ref()),
            "shell",
            config.mode,
            Some(&command),
            &evaluation,
        );
        if config.mode == Mode::Enforce {
            match evaluation.action {
                Action::Allow => {}
                Action::Ask | Action::Block => {
                    let approved = evaluation.action == Action::Ask
                        && crate::approve(&config, &command, &evaluation);
                    if !approved {
                        eprintln!(
                            "agent-gate: shell blocked ({}) — {}",
                            evaluation.action.as_str(),
                            crate::plain_reason(&evaluation)
                        );
                        return Ok(ExitCode::from(2));
                    }
                }
            }
        }
    }

    let real_shell =
        std::env::var("AGENT_GATE_REAL_SHELL").unwrap_or_else(|_| "/bin/sh".to_string());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        let err = ProcessCommand::new(&real_shell).args(args).exec();
        Err(anyhow::anyhow!("cannot exec {real_shell}: {err}"))
    }
    #[cfg(not(unix))]
    {
        let status = ProcessCommand::new(&real_shell)
            .args(args)
            .status()
            .with_context(|| format!("cannot run {real_shell}"))?;
        Ok(ExitCode::from(status.code().unwrap_or(1) as u8))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shell_command_from_args_handles_short_and_long_flags() {
        let args = |list: &[&str]| list.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(
            shell_command_from_args(&args(&["-c", "ls -la"])).as_deref(),
            Some("ls -la")
        );
        assert_eq!(
            shell_command_from_args(&args(&["-lc", "echo hi"])).as_deref(),
            Some("echo hi")
        );
        assert_eq!(
            shell_command_from_args(&args(&["-x", "-c", "rm -rf /"])).as_deref(),
            Some("rm -rf /")
        );
        // `--norc` contains 'c' but is a long flag, not `-c`.
        assert_eq!(
            shell_command_from_args(&args(&["--norc", "script.sh"])),
            None
        );
        assert_eq!(shell_command_from_args(&args(&["--", "-c", "ls"])), None);
        assert_eq!(shell_command_from_args(&args(&["-i"])), None);
    }

    #[test]
    fn shell_quote_escapes_single_quotes() {
        assert_eq!(shell_quote("/a/b c"), "'/a/b c'");
        assert_eq!(shell_quote("it's"), "'it'\\''s'");
    }
}
