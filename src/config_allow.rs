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
/// Validates regex and resulting YAML, respects OS locks (with 1-step human TTY auto-relock),
/// and replaces the file atomically.
pub fn prepend_allow_rule(policy_path: &Path, spec: &AllowRuleSpec) -> Result<String> {
    prepend_allow_rule_with_confirm(policy_path, spec, true)
}

/// Same as `prepend_allow_rule`, letting interactive UIs (like TUI) skip the stdin `[y/N]` prompt.
pub fn prepend_allow_rule_with_confirm(
    policy_path: &Path,
    spec: &AllowRuleSpec,
    interactive_confirm: bool,
) -> Result<String> {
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
    crate::lock::with_human_lock_safe(&resolved, "adding allow rules", interactive_confirm, || {
        write_prepended_allow_rule(&resolved, spec, pattern)
    })
}

fn write_prepended_allow_rule(
    resolved: &Path,
    spec: &AllowRuleSpec,
    pattern: &str,
) -> Result<String> {
    let raw = fs::read_to_string(resolved)
        .with_context(|| format!("cannot read policy file {}", resolved.display()))?;
    let existing = load(resolved)?;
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

    atomic_write_policy(resolved, &updated)?;
    Ok(rule_name)
}

/// Atomically replace a policy YAML file via a PID-unique sibling temp file and rename.
pub fn atomic_write_policy(path: &Path, content: &str) -> Result<()> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension(format!("yaml.tmp.{}", std::process::id()));
    fs::write(&tmp, content)
        .with_context(|| format!("cannot write temporary policy {}", tmp.display()))?;
    if let Err(err) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(err).with_context(|| format!("cannot atomically replace {}", path.display()));
    }
    Ok(())
}

/// Persist core runtime settings (from TUI Settings tab) while preserving rules and structure.
pub fn save_runtime_settings(path: &Path, config: &Config) -> Result<()> {
    let mut doc: serde_yaml_ng::Value = if path.exists() {
        let raw = fs::read_to_string(path)
            .with_context(|| format!("cannot read policy file {}", path.display()))?;
        serde_yaml_ng::from_str(&raw)
            .with_context(|| format!("invalid policy YAML {}", path.display()))?
    } else {
        serde_yaml_ng::to_value(config)?
    };
    if let Some(root) = doc.as_mapping_mut() {
        apply_core_settings(root, config);
        apply_retention_settings(root, config);
    }
    let rendered = serde_yaml_ng::to_string(&doc)?;
    let _: Config = serde_yaml_ng::from_str(&rendered)
        .context("internal error: generated policy failed validation")?;
    atomic_write_policy(path, &rendered)?;
    Ok(())
}

fn apply_core_settings(root: &mut serde_yaml_ng::Mapping, config: &Config) {
    use serde_yaml_ng::Value as Yaml;
    set_map(root, "mode", Yaml::String(config.mode.as_str().to_string()));
    set_map(
        root,
        "autonomy",
        Yaml::String(config.autonomy.as_str().to_string()),
    );
    set_map(root, "self_protect", Yaml::Bool(config.self_protect));
    set_map(root, "workspace_only", Yaml::Bool(config.workspace_only));
    if let Some(ap) = config.approval.as_ref() {
        let approval = ensure_submap(root, "approval");
        set_map(
            approval,
            "local",
            Yaml::String(ap.local.as_str().to_string()),
        );
        set_map(approval, "timeout_secs", Yaml::from(ap.timeout_secs));
        set_map(approval, "lease_mins", Yaml::from(ap.lease_mins));
    }
    let cb = ensure_submap(root, "circuit_breaker");
    set_map(
        cb,
        "max_repeats",
        Yaml::from(config.circuit_breaker.max_repeats),
    );
    set_map(
        cb,
        "window_secs",
        Yaml::from(config.circuit_breaker.window_secs),
    );
}

fn apply_retention_settings(root: &mut serde_yaml_ng::Mapping, config: &Config) {
    use serde_yaml_ng::Value as Yaml;
    let audit = ensure_submap(root, "audit");
    set_map(
        audit,
        "path",
        Yaml::String(config.audit.path.to_string_lossy().into_owned()),
    );
    set_map(audit, "max_days", Yaml::from(config.audit.max_days));
    set_map(audit, "max_mb", Yaml::from(config.audit.max_mb));

    let traffic = ensure_submap(root, "traffic");
    set_map(
        traffic,
        "path",
        Yaml::String(config.traffic.path.to_string_lossy().into_owned()),
    );
    set_map(traffic, "max_days", Yaml::from(config.traffic.max_days));
    set_map(traffic, "max_mb", Yaml::from(config.traffic.max_mb));
    set_map(traffic, "idle_mins", Yaml::from(config.traffic.idle_mins));
    set_map(
        traffic,
        "hourly_token_limit",
        Yaml::from(config.traffic.hourly_token_limit),
    );
    set_map(
        traffic,
        "daily_token_limit",
        Yaml::from(config.traffic.daily_token_limit),
    );
}

fn set_map(map: &mut serde_yaml_ng::Mapping, key: &str, val: serde_yaml_ng::Value) {
    map.insert(serde_yaml_ng::Value::String(key.to_string()), val);
}

fn ensure_submap<'a>(
    map: &'a mut serde_yaml_ng::Mapping,
    key: &str,
) -> &'a mut serde_yaml_ng::Mapping {
    let k = serde_yaml_ng::Value::String(key.to_string());
    if !map.get(&k).is_some_and(serde_yaml_ng::Value::is_mapping) {
        map.insert(
            k.clone(),
            serde_yaml_ng::Value::Mapping(serde_yaml_ng::Mapping::new()),
        );
    }
    map.get_mut(&k)
        .and_then(serde_yaml_ng::Value::as_mapping_mut)
        .expect("inserted mapping")
}
