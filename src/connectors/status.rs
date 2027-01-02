//! Live connector summary for TUI and `agent-gate status` dashboard output.

use std::path::Path;

use anyhow::Result;

use crate::config::Config;
use crate::connector_hooks::has_hook;
use crate::{audit, mcp_wrap};

use super::read_json_object;
use super::specs::all_specs;

pub struct LiveConnectorSummary {
    pub connectors: Vec<(String, bool, bool)>, // (display_name, detected, hooked)
    pub mcp_wrapped: usize,
    pub mcp_total: usize,
    pub shield_shims: usize,
}

pub fn live_summary(cfg: Option<&Config>) -> LiveConnectorSummary {
    let mut connectors = Vec::new();
    let mut mcp_wrapped = 0usize;
    let mut mcp_total = 0usize;

    if let Some(home) = audit::home_dir() {
        let cwd = std::env::current_dir().ok();
        let custom = cfg.map(|c| c.connectors.as_slice()).unwrap_or(&[]);
        for spec in all_specs(&home, custom) {
            let detected = spec.is_detected();
            let hooked = detected
                && spec.config_path.exists()
                && read_json_object(&spec.config_path)
                    .map(|root| has_hook(&spec, &root))
                    .unwrap_or(false);
            connectors.push((spec.display_name, detected, hooked));
        }
        for path in mcp_wrap::discover_configs(&home, cwd.as_deref()) {
            if let Some(s) = mcp_wrap::inspect_file(&path) {
                mcp_wrapped += s.wrapped;
                mcp_total += s.total_stdio;
            }
        }
    }

    let (_, shield_shims, _) = crate::shield::status_summary();
    LiveConnectorSummary {
        connectors,
        mcp_wrapped,
        mcp_total,
        shield_shims,
    }
}

/// Print an operational status overview of policy, connectors, MCP configs, channels, and audit.
pub fn run_status(policy_path: &Path) -> Result<()> {
    let home = audit::home_dir();
    let cwd = std::env::current_dir().ok();
    let resolved = audit::resolve_path(policy_path);
    println!("agent-gate status\n");

    let cfg = match crate::load_config(&resolved) {
        Ok(cfg) => {
            println!("policy:       {}", resolved.display());
            println!("mode:         {}", cfg.mode.as_str());
            println!(
                "self_protect: {}",
                if cfg.self_protect { "on" } else { "off" }
            );
            println!(
                "auto_extract: {}",
                if cfg.auto_extract { "on" } else { "off" }
            );
            println!(
                "ast_feature:  {}",
                if cfg!(feature = "ast") { "on" } else { "off" }
            );
            println!("rules:        {}", cfg.rules.len());
            Some(cfg)
        }
        Err(_) => {
            println!(
                "policy:       {} (not found: run `agent-gate setup`)",
                resolved.display()
            );
            println!(
                "ast_feature:  {}",
                if cfg!(feature = "ast") { "on" } else { "off" }
            );
            None
        }
    };

    if let Some(ref cfg) = cfg {
        print_channel_status(cfg);
    }

    println!("\nconnectors:");
    if let Some(ref home) = home {
        let custom = cfg.as_ref().map(|c| c.connectors.as_slice()).unwrap_or(&[]);
        for spec in all_specs(home, custom) {
            let state = if !spec.is_detected() {
                "not installed"
            } else if spec.config_path.exists()
                && read_json_object(&spec.config_path)
                    .map(|root| has_hook(&spec, &root))
                    .unwrap_or(false)
            {
                "hooked"
            } else {
                "detected (not hooked)"
            };
            println!("  {:<12} {state}", spec.display_name);
        }

        let (shield_on, shield_count, shield_path) = crate::shield::status_summary();
        println!(
            "\nuniversal shield: {} ({shield_count} shims, PATH={})",
            if shield_on { "enabled" } else { "disabled" },
            if shield_path { "active" } else { "inactive" }
        );

        let mcp_files = mcp_wrap::discover_configs(home, cwd.as_deref());
        if !mcp_files.is_empty() {
            println!("\nmcp configs (universal discovery):");
            for path in mcp_files {
                if let Some(summary) = mcp_wrap::inspect_file(&path) {
                    println!(
                        "  {} ({}/{} stdio servers wrapped)",
                        summary.path.display(),
                        summary.wrapped,
                        summary.total_stdio
                    );
                }
            }
        }
    }

    let audit_path = audit::resolve_path(
        &cfg.as_ref()
            .map(|c| c.audit.path.clone())
            .unwrap_or_else(|| Config::default().audit.path),
    );
    let entries = crate::tui::load(&audit_path);
    let blocks = entries.iter().filter(|e| e.action == "block").count();
    let asks = entries.iter().filter(|e| e.action == "ask").count();
    let warns = entries.iter().filter(|e| e.action == "warn").count();
    let allows = entries.iter().filter(|e| e.action == "allow").count();
    println!(
        "\naudit:        {} ({} total: {} block, {} ask, {} warn, {} allow)",
        audit_path.display(),
        entries.len(),
        blocks,
        asks,
        warns,
        allows
    );
    if let Some(last_block) = entries.iter().find(|e| e.action == "block") {
        println!(
            "last_block:   {} [{}] {}",
            audit::format_ts(last_block.ts),
            last_block.rule,
            last_block.command
        );
    }
    Ok(())
}

fn print_channel_status(cfg: &Config) {
    let tg_status = match cfg.approval.as_ref().and_then(|a| a.telegram.as_ref()) {
        None => "off".to_string(),
        Some(tg) => {
            let has_token = std::env::var(&tg.token_env)
                .map(|v| !v.trim().is_empty())
                .unwrap_or(false);
            if has_token && !tg.chat_id.trim().is_empty() {
                format!("ready (chat_id={})", tg.chat_id)
            } else {
                format!("configured but missing {} or chat_id", tg.token_env)
            }
        }
    };
    let wh_status = match cfg.alerts.as_ref().and_then(|a| a.webhook.as_ref()) {
        None => "off".to_string(),
        Some(wh) => {
            let has_url = std::env::var(&wh.url_env)
                .map(|v| !v.trim().is_empty())
                .unwrap_or(false);
            if has_url {
                format!("ready (env={})", wh.url_env)
            } else {
                format!("configured but {} is not set", wh.url_env)
            }
        }
    };
    println!("telegram:     {tg_status}");
    println!("webhook:      {wh_status}");
}
