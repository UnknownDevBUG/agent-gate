//! Quick-allow policy insertion (`agent-gate allow` & TUI `[A]`) with comment preservation,
//! regex validation, OS-lock safety, and atomic file replacement.

use std::fs;
use std::path::Path;

use anyhow::{bail, Context, Result};

use crate::audit;
use crate::config::{load, Config};

#[derive(Debug, Clone)]
pub struct AllowRuleSpec {
    pub name: Option<String>,
    pub tool: Option<String>,
    pub pattern: String,
    pub reason: Option<String>,
}

/// Build an exact-match regex pattern for a literal command string (used by Quick-Allow).
pub fn exact_command_pattern(cmd: &str) -> String {
    format!("^{}$", regex::escape(cmd.trim()))
}

fn yaml_single_quoted(value: &str) -> String {
    format!("'{}'", value.replace('\'', "''"))
}

fn auto_allow_rule_name(tool: Option<&str>, pattern: &str) -> String {
    let mut slug = String::new();
    for ch in pattern.chars() {
        if ch.is_ascii_alphanumeric() {
            slug.push(ch.to_ascii_lowercase());
            if slug.len() >= 24 {
                break;
            }
        } else if !slug.ends_with('-') && !slug.is_empty() {
            slug.push('-');
        }
    }
    let slug = slug.trim_matches('-');
    let slug = if slug.is_empty() { "custom" } else { slug };
    match tool.map(str::trim).filter(|t| !t.is_empty()) {
        Some(t) => format!("allow-{}-{}", t.to_ascii_lowercase(), slug),
        None => format!("allow-{slug}"),
    }
}

/// Insert a formatted YAML rule block at the top of `rules:` while preserving existing comments.
pub fn insert_rule_top_yaml(yaml_text: &str, rule_block: &str) -> String {
    let mut out: Vec<String> = Vec::new();
    let mut inserted = false;
    for line in yaml_text.lines() {
        let trimmed = line.trim();
        if !inserted && !line.starts_with(' ') && !line.starts_with('\t') {
            if trimmed == "rules: []" || trimmed == "rules:[]" {
                out.push("rules:".to_string());
                out.push(rule_block.to_string());
                inserted = true;
                continue;
            }
            if trimmed == "rules:" || trimmed.starts_with("rules: #") {
                out.push(line.to_string());
                out.push(rule_block.to_string());
                inserted = true;
                continue;
            }
        }
        out.push(line.to_string());
    }
    if !inserted {
        if !out.is_empty() && !out.last().is_some_and(|l| l.is_empty()) {
            out.push(String::new());
        }
        out.push("rules:".to_string());
        out.push(rule_block.to_string());
    }
    let mut joined = out.join("\n");
    joined.push('\n');
    joined
}

/// Prepend a narrow `allow` rule to the top of `policy_path` (first-match precedence).
/// Validates regex and resulting YAML, refuses to mutate OS-locked policies, and writes atomically.
pub fn prepend_allow_rule(policy_path: &Path, spec: &AllowRuleSpec) -> Result<String> {
    let pattern = spec.pattern.trim();
    if pattern.is_empty() {
        bail!("allow pattern cannot be empty");
    }
    regex::Regex::new(pattern).with_context(|| format!("invalid regex pattern '{pattern}'"))?;

    let resolved = audit::resolve_path(policy_path);
    if !resolved.exists() {
        bail!(
            "policy file {} not found (run `agent-gate setup` or `agent-gate init` first)",
            resolved.display()
        );
    }
    if crate::lock::is_locked(&resolved) {
        bail!(
            "policy file {} is OS-locked — run `agent-gate unlock` before adding allow rules",
            resolved.display()
        );
    }

    let raw = fs::read_to_string(&resolved)
        .with_context(|| format!("cannot read policy file {}", resolved.display()))?;
    let existing = load(&resolved)?;
    let base_name = spec
        .name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| auto_allow_rule_name(spec.tool.as_deref(), pattern));
    let mut rule_name = base_name.clone();
    let mut suffix = 2usize;
    while existing.rules.iter().any(|r| r.name == rule_name) {
        rule_name = format!("{base_name}-{suffix}");
        suffix += 1;
    }

    let reason = spec
        .reason
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("explicit quick-allow override");

    let mut block_lines = vec![format!("  - name: {}", yaml_single_quoted(&rule_name))];
    if let Some(tool) = spec
        .tool
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        block_lines.push(format!("    tool: {}", yaml_single_quoted(tool)));
    }
    block_lines.push(format!("    pattern: {}", yaml_single_quoted(pattern)));
    block_lines.push("    action: allow".to_string());
    block_lines.push(format!("    reason: {}", yaml_single_quoted(reason)));
    let rule_block = block_lines.join("\n");

    let updated = insert_rule_top_yaml(&raw, &rule_block);
    let parsed: Config = serde_yaml_ng::from_str(&updated).with_context(|| {
        format!(
            "updated policy {} would be invalid YAML",
            resolved.display()
        )
    })?;
    crate::policy::CompiledPolicy::compile(&parsed.rules)
        .context("updated policy rules failed to compile")?;

    let tmp = resolved.with_extension(format!("yaml.tmp.{}", std::process::id()));
    fs::write(&tmp, &updated)
        .with_context(|| format!("cannot write temporary policy {}", tmp.display()))?;
    if let Err(err) = fs::rename(&tmp, &resolved) {
        let _ = fs::remove_file(&tmp);
        return Err(err)
            .with_context(|| format!("cannot atomically replace {}", resolved.display()));
    }
    Ok(rule_name)
}
