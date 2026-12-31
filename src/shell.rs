//! Best-effort shell wrapper (`wrap` + `shell` shim).
//!
//! Sets `SHELL` for the child agent process so shell invocations via `$SHELL -c`
//! pass through the policy before exec'ing the real shell.

use std::io::{IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command as ProcessCommand, ExitCode, Stdio};
use std::sync::Arc;

use anyhow::{Context, Result};

use crate::broker::SecretBroker;
use crate::config::{Action, Mode};
use crate::policy::CompiledPolicy;
use crate::{alerts, audit, proxy, security};

#[derive(Debug, Clone, Default)]
pub struct WrapOptions {
    pub enable_proxy: bool,
    pub enable_broker: bool,
    pub proxy_upstream: Option<String>,
}

const MAX_SHELL_INPUT_BYTES: usize = 1024 * 1024;

/// Extract the command string passed to `-c` (handling combined flags like `-lc`,
/// separate flags like `-x -c`, `sh -c -- 'cmd'`, long flags like `--norc`, and `--` termination).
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
                let next_idx = if args.get(i + 1).map(String::as_str) == Some("--") {
                    i + 2
                } else {
                    i + 1
                };
                return args.get(next_idx).cloned();
            }
            i += 1;
            continue;
        }
        // First non-option token is a script path, not `-c`.
        return None;
    }
    None
}

/// Extract a script file path when `$SHELL [flags] <script.sh>` is invoked without `-c` or `-s`.
pub fn shell_script_path_from_args(args: &[String]) -> Option<PathBuf> {
    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        if arg == "--" {
            return args.get(i + 1).map(PathBuf::from);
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
            if arg[1..].contains('c') || arg[1..].contains('s') {
                return None;
            }
            i += 1;
            continue;
        }
        return Some(PathBuf::from(arg));
    }
    None
}

fn has_stdin_flag(args: &[String]) -> bool {
    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        if arg == "--" {
            return false;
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
                return false;
            }
            if arg[1..].contains('s') {
                return true;
            }
            i += 1;
            continue;
        }
        return false;
    }
    false
}

pub fn shell_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

pub fn run_wrap(policy_path: &Path, command: &[String], opts: WrapOptions) -> Result<ExitCode> {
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

    let need_proxy = opts.enable_proxy || opts.enable_broker;
    let (ephemeral_proxy, active_broker) = if need_proxy {
        // Fail closed when `--proxy` or `--broker` is requested and the policy cannot be loaded.
        let cfg = crate::load_config(policy_path).with_context(|| {
            format!("cannot load policy for --proxy: {}", policy_path.display())
        })?;
        let broker = if opts.enable_broker || cfg.broker.enabled {
            Some(Arc::new(SecretBroker::from_process_env(&cfg.broker)))
        } else {
            None
        };
        let handle = proxy::start_ephemeral(
            cfg.traffic,
            cfg.audit.path,
            proxy::ProxyOptions {
                host: "127.0.0.1".to_string(),
                port: 0,
                upstream: opts.proxy_upstream,
                agent: Some(wrapped_agent.clone()),
                broker: broker.as_ref().map(Arc::clone),
            },
        )?;
        (Some(handle), broker)
    } else {
        (None, None)
    };

    let mut child = ProcessCommand::new(&command[0]);
    child
        .args(&command[1..])
        .env("SHELL", &wrapper)
        .env("AGENT_GATE_REAL_SHELL", &real_shell)
        .env("AGENT_GATE_POLICY", &policy_abs)
        .env("AGENT_GATE_AGENT", &wrapped_agent);
    if let Some(ep) = ephemeral_proxy.as_ref() {
        for (k, v) in ep.env_vars() {
            child.env(k, v);
        }
    }
    if let Some(broker) = active_broker.as_ref() {
        for (k, dummy) in broker.child_env_overrides() {
            child.env(k, dummy);
        }
    }

    let status = child
        .status()
        .with_context(|| format!("cannot start agent command: {}", command[0]))?;
    if let Some(ep) = ephemeral_proxy {
        ep.stop();
    }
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

    let mut piped_stdin_bytes: Option<Vec<u8>> = None;
    let evaluated_command: Option<(String, String)> = if let Some(command) =
        shell_command_from_args(args)
    {
        Some((command.clone(), command))
    } else if let Some(script_path) = shell_script_path_from_args(args) {
        let meta = match std::fs::metadata(&script_path) {
            Ok(m) => m,
            Err(err) => {
                eprintln!(
                    "agent-gate: shell blocked (fail closed): cannot inspect script {}: {err}",
                    script_path.display()
                );
                return Ok(ExitCode::from(2));
            }
        };
        if !meta.is_file() {
            eprintln!(
                "agent-gate: shell blocked (fail closed): {} is not a regular file",
                script_path.display()
            );
            return Ok(ExitCode::from(2));
        }
        if meta.len() > MAX_SHELL_INPUT_BYTES as u64 {
            eprintln!(
                "agent-gate: shell blocked (fail closed): script {} exceeds {MAX_SHELL_INPUT_BYTES} byte limit",
                script_path.display()
            );
            return Ok(ExitCode::from(2));
        }
        let script_text = match std::fs::read_to_string(&script_path) {
            Ok(s) => s,
            Err(err) => {
                eprintln!(
                    "agent-gate: shell blocked (fail closed): cannot read script {}: {err}",
                    script_path.display()
                );
                return Ok(ExitCode::from(2));
            }
        };
        Some((format!("script:{}", script_path.display()), script_text))
    } else if has_stdin_flag(args) || !std::io::stdin().is_terminal() {
        let mut buf = Vec::new();
        let read_res = std::io::stdin()
            .take((MAX_SHELL_INPUT_BYTES + 1) as u64)
            .read_to_end(&mut buf);
        if let Err(err) = read_res {
            eprintln!("agent-gate: shell blocked (fail closed): cannot read stdin: {err}");
            return Ok(ExitCode::from(2));
        }
        if buf.len() > MAX_SHELL_INPUT_BYTES {
            eprintln!(
                "agent-gate: shell blocked (fail closed): piped stdin exceeds {MAX_SHELL_INPUT_BYTES} byte limit"
            );
            return Ok(ExitCode::from(2));
        }
        let text = String::from_utf8_lossy(&buf).into_owned();
        piped_stdin_bytes = Some(buf);
        if text.trim().is_empty() {
            None
        } else {
            Some(("shell:stdin".to_string(), text))
        }
    } else {
        None
    };

    if let Some((display_cmd, script_body)) = evaluated_command {
        let started = std::time::Instant::now();
        let agent_name = std::env::var("AGENT_GATE_AGENT")
            .ok()
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "shell-wrap".to_string());
        let mut req = security::SecurityRequest::new("shell", agent_name);
        req.tool = Some("shell".to_string());
        req.command = Some(display_cmd.clone());
        req.targets = vec![script_body.clone()];
        // Also evaluate individual non-comment lines of multi-line scripts so line-anchored rules match.
        if script_body.contains('\n') {
            for line in script_body.lines() {
                let t = line.trim();
                if !t.is_empty() && !t.starts_with('#') {
                    req.targets.push(t.to_string());
                }
            }
        }
        let mut evaluation = security::evaluate(&config, &compiled, policy_path, &req);
        let elapsed_ms = started.elapsed().as_millis() as u64;
        let record = req.to_audit_record(&config, &evaluation, elapsed_ms);
        if let Err(err) = audit::append(&config.audit, &record) {
            eprintln!("agent-gate: warning: failed to write audit log: {err:#}");
            if config.audit.fail_closed && evaluation.action != Action::Block {
                evaluation = crate::policy::Evaluation {
                    action: Action::Block,
                    rule: Some("audit-fail-closed".to_string()),
                    reason: Some(format!("audit log unavailable (fail closed): {err}")),
                };
            }
        }
        alerts::notify(
            config.alerts.as_ref().and_then(|a| a.webhook.as_ref()),
            "shell",
            config.mode,
            Some(&display_cmd),
            &evaluation,
        );
        if config.mode == Mode::Enforce {
            match evaluation.action {
                Action::Allow => {}
                Action::Ask | Action::Block => {
                    let approved = evaluation.action == Action::Ask
                        && crate::approve(
                            &config,
                            &display_cmd,
                            &evaluation,
                            Some(&req.request_id),
                        );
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
    let mut cmd = ProcessCommand::new(&real_shell);
    cmd.args(args);
    // Strip shell startup-injection variables so `BASH_ENV=/tmp/evil.sh $SHELL -c ...` cannot
    // execute uninspected code before the gated command runs.
    for var in ["BASH_ENV", "ENV", "ZDOTDIR", "CDPATH"] {
        cmd.env_remove(var);
    }
    for (k, _) in std::env::vars() {
        if k.starts_with("BASH_FUNC_") {
            cmd.env_remove(&k);
        }
    }
    if let Some(stdin_bytes) = piped_stdin_bytes {
        let mut child = cmd
            .stdin(Stdio::piped())
            .spawn()
            .with_context(|| format!("cannot spawn {real_shell}"))?;
        if let Some(mut stdin_pipe) = child.stdin.take() {
            let _ = stdin_pipe.write_all(&stdin_bytes);
        }
        let status = child
            .wait()
            .with_context(|| format!("cannot wait for {real_shell}"))?;
        return Ok(ExitCode::from(status.code().unwrap_or(1) as u8));
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        let err = cmd.exec();
        Err(anyhow::anyhow!("cannot exec {real_shell}: {err}"))
    }
    #[cfg(not(unix))]
    {
        let status = cmd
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
        assert_eq!(
            shell_command_from_args(&args(&["-c", "--", "rm -rf /"])).as_deref(),
            Some("rm -rf /")
        );
        assert_eq!(
            shell_script_path_from_args(&args(&["--norc", "script.sh"])),
            Some(PathBuf::from("script.sh"))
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
