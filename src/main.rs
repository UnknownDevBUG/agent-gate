mod alerts;
mod approval;
mod approval_local;
mod approval_queue;
mod ast;
mod audit;
mod broker;
mod catalog;
mod cli;
mod cli_ops;
mod config;
mod config_allow;
mod connector_hooks;
mod connectors;
mod doctor;
mod egress;
mod hook;
mod http_wire;
mod impact;
mod lock;
mod lockfile;
mod mcp;
mod mcp_extract;
mod mcp_http;
mod mcp_wrap;
mod packs;
mod pkg_guard;
mod policy;
mod proctree;
mod protocol;
mod proxy;
mod report;
mod report_html;
mod sandbox;
mod scan;
mod security;
mod shell;
mod shield;
mod taint;
mod traffic;
mod tui;
mod undo;

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::{bail, Context, Result};
use clap::Parser;

use crate::cli::{Cli, Command, DEFAULT_POLICY_FILE};
use crate::config::{Action, Config};
use crate::policy::{CompiledPolicy, Evaluation};

pub(crate) use crate::hook::{approve, plain_reason};

fn main() -> ExitCode {
    cli_ops::reset_sigpipe();
    if let Some(shim_cmd) = shield::invoked_shim_name() {
        return shield::dispatch(&shim_cmd);
    }
    let cli = Cli::parse();
    let is_hook = matches!(&cli.command, Command::Hook);
    match run(cli) {
        Ok(code) => code,
        Err(err) => {
            eprintln!("agent-gate: {err:#}");
            ExitCode::from(if is_hook { 2 } else { 1 })
        }
    }
}

fn resolve_policy_path(explicit: Option<PathBuf>, prefer_global: bool) -> PathBuf {
    if let Some(path) = explicit {
        return audit::resolve_path(&path);
    }
    let local = PathBuf::from(DEFAULT_POLICY_FILE);
    if !prefer_global && local.exists() {
        return local;
    }
    let global = connectors::default_policy_path();
    if prefer_global || global.exists() {
        return global;
    }
    local
}

fn run(cli: Cli) -> Result<ExitCode> {
    let prefer_global = matches!(
        &cli.command,
        Command::Setup { .. } | Command::McpWrap { .. } | Command::Env
    );
    let policy_path = resolve_policy_path(cli.policy, prefer_global);
    dispatch_command(&policy_path, cli.command)
}

fn dispatch_command(policy_path: &Path, command: Command) -> Result<ExitCode> {
    match command {
        Command::Setup {
            mode,
            pack,
            agent,
            mcp,
            all,
            dry_run,
        } => {
            let eff = mode.unwrap_or_else(|| if all { "enforce" } else { "observe" }.to_string());
            connectors::run_setup(policy_path, &eff, &pack, &agent, mcp, all, dry_run)?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Unhook { agent, dry_run } => {
            connectors::run_unhook(policy_path, &agent, dry_run)?;
            Ok(ExitCode::SUCCESS)
        }
        Command::McpWrap {
            file,
            undo,
            dry_run,
        } => {
            mcp_wrap::run(policy_path, file.as_deref(), undo, dry_run)?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Env => {
            connectors::run_env(policy_path);
            Ok(ExitCode::SUCCESS)
        }
        Command::Mode { mode } => {
            connectors::run_set_mode(policy_path, &mode)?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Allow {
            tool,
            pattern,
            command,
            name,
            reason,
        } => run_allow(policy_path, tool, pattern, command, name, reason),
        Command::Status => {
            connectors::run_status(policy_path)?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Doctor { fix, bom, json } => doctor::run(policy_path, fix, bom, json),
        Command::Report {
            format,
            window,
            output,
            pdf,
        } => {
            report::run(
                policy_path,
                &report::ReportOptions {
                    format: &format,
                    window: &window,
                    output: output.as_deref(),
                    pdf: pdf.as_deref(),
                },
            )?;
            Ok(ExitCode::SUCCESS)
        }
        Command::AuditVerify { file } => cli_ops::run_audit_verify(policy_path, file),
        Command::Hook => hook::run_hook(policy_path),
        Command::Check => run_check(policy_path),
        Command::Eval { command, tool } => run_eval(policy_path, &command, tool.as_deref()),
        Command::Init {
            output,
            mode,
            pack,
            force,
        } => run_init(&output, &mode, &pack, force),
        Command::Scan { path, json } => cli_ops::run_scan(&path, json),
        Command::ScanInstalled { json } => cli_ops::run_scan_installed(json),
        Command::ScanRepo { path, json } => cli_ops::run_scan_repo(&path, json),
        Command::CheckPkg {
            ecosystem,
            package,
            offline,
            min_age_days,
            json,
        } => pkg_guard::run_cli(&ecosystem, &package, offline, min_age_days, json),
        Command::Logs {
            limit,
            file,
            action,
            json,
        } => cli_ops::run_logs(policy_path, limit, file, action.as_deref(), json),
        Command::ShowConfig { json } => cli_ops::run_show_config(policy_path, json),
        other => dispatch_runtime_command(policy_path, other),
    }
}

fn dispatch_runtime_command(policy_path: &Path, command: Command) -> Result<ExitCode> {
    match command {
        Command::McpProxy { command } => mcp::run(policy_path, &command),
        Command::McpHttpProxy {
            upstream,
            host,
            port,
        } => {
            mcp_http::run(
                policy_path,
                &mcp_http::McpHttpOptions {
                    host,
                    port,
                    upstream,
                },
            )?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Wrap {
            proxy,
            broker,
            upstream,
            command,
        } => {
            if upstream.is_some() && !proxy && !broker {
                bail!("--upstream requires --proxy or --broker");
            }
            shell::run_wrap(
                policy_path,
                &command,
                shell::WrapOptions {
                    enable_proxy: proxy,
                    enable_broker: broker,
                    proxy_upstream: upstream,
                },
            )
        }
        Command::Shell { args } => shell::run_shell(policy_path, &args),
        Command::Lockfile {
            action,
            file,
            global,
            probe,
        } => lockfile::run(&lockfile::LockfileOptions {
            action,
            file,
            global,
            probe,
        }),
        Command::Lock { all } => {
            let cfg = load_config(policy_path).ok();
            lock::run_lock(policy_path, cfg.as_ref(), all)?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Unlock { all } => {
            let cfg = load_config(policy_path).ok();
            lock::run_unlock(policy_path, cfg.as_ref(), all)?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Proxy {
            host,
            port,
            upstream,
            agent,
        } => cli_ops::run_proxy_cmd(policy_path, host, port, upstream, agent),
        Command::Sandbox {
            no_net,
            allow_host,
            allow_write,
            dry_run,
            command,
        } => cli_ops::run_sandbox_cmd(
            policy_path,
            no_net,
            allow_host,
            allow_write,
            dry_run,
            &command,
        ),
        Command::Shield { action, cmds } => shield::run_cli(&action, cmds.as_deref()),
        Command::Autonomy { level } => cli_ops::run_autonomy(policy_path, level.as_deref()),
        Command::Undo {
            action,
            dir,
            id,
            label,
            dry_run,
        } => undo::run_cli(
            &action,
            dir.as_deref(),
            id.as_deref(),
            label.as_deref(),
            dry_run,
        ),
        Command::Tui { tab } => cli_ops::run_tui(policy_path, &tab),
        _ => unreachable!("handled in dispatch_command"),
    }
}

fn run_allow(
    policy_path: &Path,
    tool: Option<String>,
    pattern: Option<String>,
    command: Option<String>,
    name: Option<String>,
    reason: Option<String>,
) -> Result<ExitCode> {
    let pat = match (pattern, command) {
        (Some(p), None) => p,
        (None, Some(c)) => config::exact_command_pattern(&c),
        _ => bail!("provide either --pattern <REGEX> or --command <CMD>"),
    };
    let rule_name = config::prepend_allow_rule(
        policy_path,
        &config::AllowRuleSpec {
            name,
            tool,
            pattern: pat,
            reason,
        },
    )?;
    println!(
        "agent-gate: added top-priority allow rule '{rule_name}' to {}",
        policy_path.display()
    );
    Ok(ExitCode::SUCCESS)
}

pub(crate) fn load_config(path: &Path) -> Result<Config> {
    config::load(path)
}

pub(crate) fn evaluate_command(
    cfg: &Config,
    compiled: &CompiledPolicy,
    policy_path: &Path,
    command: &str,
    tool_name: Option<&str>,
) -> Evaluation {
    cli_ops::evaluate_command(cfg, compiled, policy_path, command, tool_name)
}

fn run_check(policy_path: &Path) -> Result<ExitCode> {
    let cfg = load_config(policy_path)?;
    let _compiled = CompiledPolicy::compile(&cfg.rules)?;
    let mut warnings = config::lint_schema(policy_path)?;
    warnings.extend(policy::lint_rules(&cfg.rules));

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = std::fs::metadata(policy_path) {
            if meta.permissions().mode() & 0o002 != 0 {
                warnings.push(format!(
                    "policy file {} is world-writable (run chmod 600 or 644)",
                    policy_path.display()
                ));
            }
        }
    }

    if let Some(tg) = cfg.approval.as_ref().and_then(|a| a.telegram.as_ref()) {
        if tg.chat_id.trim().is_empty() {
            warnings.push("approval.telegram.chat_id is empty".to_string());
        }
        if std::env::var(&tg.token_env)
            .map(|v| v.trim().is_empty())
            .unwrap_or(true)
        {
            warnings.push(format!(
                "approval.telegram env var '{}' is not set (ask rules will fail closed)",
                tg.token_env
            ));
        }
    }
    if let Some(wh) = cfg.alerts.as_ref().and_then(|a| a.webhook.as_ref()) {
        if std::env::var(&wh.url_env)
            .map(|v| v.trim().is_empty())
            .unwrap_or(true)
        {
            warnings.push(format!(
                "alerts.webhook env var '{}' is not set (alerts will be skipped)",
                wh.url_env
            ));
        }
    }

    println!(
        "agent-gate: policy OK ({}, mode={}, self_protect={}, auto_extract={}, rules={}, ast={})",
        policy_path.display(),
        cfg.mode.as_str(),
        if cfg.self_protect { "on" } else { "off" },
        if cfg.auto_extract { "on" } else { "off" },
        cfg.rules.len(),
        if cfg!(feature = "ast") { "on" } else { "off" }
    );
    for warning in &warnings {
        println!("  warning: {warning}");
    }
    Ok(ExitCode::SUCCESS)
}

fn run_eval(policy_path: &Path, command: &str, tool: Option<&str>) -> Result<ExitCode> {
    let cfg = load_config(policy_path)?;
    let compiled = CompiledPolicy::compile(&cfg.rules)?;
    let expanded = ast::expand(command);
    let evaluation = evaluate_command(&cfg, &compiled, policy_path, command, tool);

    println!("action: {}", evaluation.action.as_str());
    println!("rule:   {}", evaluation.rule.as_deref().unwrap_or("-"));
    println!("reason: {}", evaluation.reason.as_deref().unwrap_or("-"));
    println!("mode:   {}", cfg.mode.as_str());
    if !expanded.is_empty() {
        println!("ast_candidates:");
        for candidate in &expanded {
            println!("  - {}", audit::redact(candidate));
        }
    }
    match evaluation.action {
        Action::Allow => Ok(ExitCode::SUCCESS),
        Action::Ask | Action::Block => Ok(ExitCode::from(2)),
    }
}

fn run_init(output: &Path, mode: &str, pack: &str, force: bool) -> Result<ExitCode> {
    let content = packs::render(pack, mode)?;
    if output.exists() && !force {
        bail!(
            "{} already exists (pass --force to overwrite)",
            output.display()
        );
    }
    if let Some(parent) = output.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(output, content)
        .with_context(|| format!("cannot write {}", output.display()))?;
    println!(
        "wrote starter policy to {} (pack: {pack}, mode: {mode})",
        output.display()
    );
    println!("next: run `agent-gate --policy {} check`", output.display());
    Ok(ExitCode::SUCCESS)
}
