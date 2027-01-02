//! Recursive policy YAML loader (`extends:` inheritance), config merging, and schema linter.

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};

use crate::audit;

use super::{
    BrokerConfig, Config, Mode, SandboxConfig, CURRENT_SCHEMA_VERSION, KNOWN_TOP_KEYS,
    MAX_EXTENDS_DEPTH,
};

pub fn load(path: &Path) -> Result<Config> {
    let mut visited = HashSet::new();
    load_recursive(path, 0, &mut visited)
}

fn load_recursive(path: &Path, depth: usize, visited: &mut HashSet<PathBuf>) -> Result<Config> {
    if depth > MAX_EXTENDS_DEPTH {
        bail!(
            "policy `extends` nesting exceeds maximum depth ({MAX_EXTENDS_DEPTH}) at {}",
            path.display()
        );
    }
    let resolved = audit::resolve_path(path);
    let canon = fs::canonicalize(&resolved).unwrap_or_else(|_| resolved.clone());
    if !visited.insert(canon.clone()) {
        bail!(
            "circular policy `extends` reference detected at {}",
            resolved.display()
        );
    }
    let text = fs::read_to_string(&resolved)
        .with_context(|| format!("cannot read policy file {}", resolved.display()))?;
    let raw_val: serde_yaml_ng::Value = serde_yaml_ng::from_str(&text)
        .with_context(|| format!("invalid policy file {}", resolved.display()))?;
    let child: Config = serde_yaml_ng::from_value(raw_val.clone())
        .with_context(|| format!("invalid policy file {}", resolved.display()))?;
    if let Some(ver) = child.version {
        if ver != CURRENT_SCHEMA_VERSION {
            bail!(
                "unsupported policy schema version {ver} in {} (this binary supports version {CURRENT_SCHEMA_VERSION})",
                resolved.display()
            );
        }
    }

    let Some(parent_ref) = child.extends.as_deref() else {
        return Ok(child);
    };
    let parent_path = resolve_extends_path(&resolved, parent_ref);
    let parent = load_recursive(&parent_path, depth + 1, visited)?;
    Ok(merge_configs(parent, child, &raw_val))
}

fn resolve_extends_path(child_path: &Path, extends_ref: &Path) -> PathBuf {
    let text = extends_ref.to_string_lossy();
    if text == "~" || text.starts_with("~/") || extends_ref.is_absolute() {
        return audit::resolve_path(extends_ref);
    }
    child_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(|p| p.join(extends_ref))
        .unwrap_or_else(|| extends_ref.to_path_buf())
}

fn pick_key<T>(raw: &serde_yaml_ng::Value, key: &str, child: T, parent: T) -> T {
    let has = raw
        .as_mapping()
        .is_some_and(|m| m.contains_key(serde_yaml_ng::Value::String(key.to_string())));
    if has {
        child
    } else {
        parent
    }
}

fn merge_configs(parent: Config, child: Config, child_raw: &serde_yaml_ng::Value) -> Config {
    // Child rules evaluate FIRST (first match wins), followed by inherited parent rules.
    let mut rules = child.rules;
    rules.extend(parent.rules);

    let mut extra_paths = child.extra_paths;
    extend_unique(&mut extra_paths, parent.extra_paths);

    let mut connectors = child.connectors;
    for c in parent.connectors {
        if !connectors
            .iter()
            .any(|x| x.name.eq_ignore_ascii_case(&c.name))
        {
            connectors.push(c);
        }
    }

    Config {
        version: child.version.or(parent.version),
        extends: child.extends,
        mode: pick_key(child_raw, "mode", child.mode, parent.mode),
        autonomy: pick_key(child_raw, "autonomy", child.autonomy, parent.autonomy),
        self_protect: pick_key(
            child_raw,
            "self_protect",
            child.self_protect,
            parent.self_protect,
        ),
        workspace_only: pick_key(
            child_raw,
            "workspace_only",
            child.workspace_only,
            parent.workspace_only,
        ),
        circuit_breaker: pick_key(
            child_raw,
            "circuit_breaker",
            child.circuit_breaker,
            parent.circuit_breaker,
        ),
        format: pick_key(child_raw, "format", child.format, parent.format),
        command_path: pick_key(
            child_raw,
            "command_path",
            child.command_path,
            parent.command_path,
        ),
        extra_paths,
        auto_extract: pick_key(
            child_raw,
            "auto_extract",
            child.auto_extract,
            parent.auto_extract,
        ),
        connectors,
        approval: pick_key(child_raw, "approval", child.approval, parent.approval),
        alerts: pick_key(child_raw, "alerts", child.alerts, parent.alerts),
        audit: pick_key(child_raw, "audit", child.audit, parent.audit),
        traffic: pick_key(child_raw, "traffic", child.traffic, parent.traffic),
        sandbox: merge_sandbox(parent.sandbox, child.sandbox),
        broker: merge_broker(parent.broker, child.broker),
        taint: pick_key(child_raw, "taint", child.taint, parent.taint),
        shield: pick_key(child_raw, "shield", child.shield, parent.shield),
        supply_chain: pick_key(
            child_raw,
            "supply_chain",
            child.supply_chain,
            parent.supply_chain,
        ),
        rules,
    }
}

fn extend_unique<T: PartialEq>(dst: &mut Vec<T>, src: Vec<T>) {
    for item in src {
        if !dst.contains(&item) {
            dst.push(item);
        }
    }
}

fn merge_sandbox(mut parent: SandboxConfig, child: SandboxConfig) -> SandboxConfig {
    extend_unique(&mut parent.deny_read, child.deny_read);
    extend_unique(&mut parent.allow_hosts, child.allow_hosts);
    parent
}

fn merge_broker(mut parent: BrokerConfig, child: BrokerConfig) -> BrokerConfig {
    parent.bindings.extend(child.bindings);
    parent.enabled |= child.enabled;
    parent
}

/// Inspect raw policy YAML for schema v1 migration hints and unknown top-level keys.
pub fn lint_schema(path: &Path) -> Result<Vec<String>> {
    let resolved = audit::resolve_path(path);
    let text = fs::read_to_string(&resolved)
        .with_context(|| format!("cannot read policy file {}", resolved.display()))?;
    let raw: serde_yaml_ng::Value = serde_yaml_ng::from_str(&text)
        .with_context(|| format!("invalid policy file {}", resolved.display()))?;
    let mut warnings = Vec::new();
    let Some(map) = raw.as_mapping() else {
        return Ok(warnings);
    };
    if !map.contains_key(serde_yaml_ng::Value::String("version".to_string())) {
        warnings.push(
            "policy omits `version: 1` (v0.x compatibility mode: add `version: 1` to lock schema v1)"
                .to_string(),
        );
    }
    for key in map.keys().filter_map(serde_yaml_ng::Value::as_str) {
        if !KNOWN_TOP_KEYS.contains(&key) {
            let hint = match key {
                "self-protect" => " (did you mean `self_protect`?)",
                "workspace-only" => " (did you mean `workspace_only`?)",
                "auto-extract" => " (did you mean `auto_extract`?)",
                "command-path" => " (did you mean `command_path`?)",
                "extra-paths" => " (did you mean `extra_paths`?)",
                "circuit-breaker" => " (did you mean `circuit_breaker`?)",
                _ => "",
            };
            warnings.push(format!("unknown top-level key '{key}'{hint}"));
        }
    }
    // Warn if a child policy using `extends:` weakens parent security controls.
    if let Some(extends_raw) = map
        .get(serde_yaml_ng::Value::String("extends".to_string()))
        .and_then(serde_yaml_ng::Value::as_str)
    {
        let base_path = resolve_extends_path(&resolved, Path::new(extends_raw));
        if let (Ok(parent), Ok(effective)) = (load(&base_path), load(&resolved)) {
            if parent.mode == Mode::Enforce && effective.mode == Mode::Observe {
                warnings.push(format!(
                    "policy extends '{}' but downgrades `mode: enforce` to `mode: observe`",
                    base_path.display()
                ));
            }
            if parent.self_protect && !effective.self_protect {
                warnings.push(format!(
                    "policy extends '{}' but disables `self_protect`",
                    base_path.display()
                ));
            }
            if parent.workspace_only && !effective.workspace_only {
                warnings.push(format!(
                    "policy extends '{}' but disables `workspace_only`",
                    base_path.display()
                ));
            }
            if parent.circuit_breaker.max_repeats > 0 && effective.circuit_breaker.max_repeats == 0
            {
                warnings.push(format!(
                    "policy extends '{}' but disables `circuit_breaker`",
                    base_path.display()
                ));
            }
            if parent.audit.fail_closed && !effective.audit.fail_closed {
                warnings.push(format!(
                    "policy extends '{}' but disables `audit.fail_closed`",
                    base_path.display()
                ));
            }
        }
    }
    Ok(warnings)
}
