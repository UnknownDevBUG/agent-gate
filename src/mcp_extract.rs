//! JSON-RPC payload target, path, write-content, and string-leaf extractors for `mcp-proxy`.

use serde_json::Value;

#[cfg(test)]
use crate::ast;

pub fn mcp_tool_command(payload: &Value) -> Option<String> {
    let params = payload.get("params")?;
    let name = params.get("name").and_then(Value::as_str).unwrap_or("");
    match params.get("arguments") {
        Some(args) => Some(format!("{name} {args}")),
        None => Some(name.to_string()),
    }
}

/// Raw targets before AST expansion (central `security::evaluate` expands every target).
/// For file-mutating tools (`write_file`, `edit_file`, etc.), file body/content keys are
/// excluded so command rules do not false-positive on documentation or code being written.
pub(crate) fn mcp_tool_raw_targets(payload: &Value, tool_name: Option<&str>) -> Vec<String> {
    let mut out = Vec::new();
    let is_write = crate::policy::is_write_tool_name(tool_name);
    if is_write {
        let paths = mcp_tool_paths(payload);
        if !paths.is_empty() {
            out.extend(paths);
            return out;
        }
        if let Some(args) = payload.pointer("/params/arguments") {
            collect_string_leaves_filtered(args, true, &mut out);
        }
        return out;
    }
    if let Some(summary) = mcp_tool_command(payload) {
        out.push(summary);
    }
    if let Some(args) = payload.pointer("/params/arguments") {
        collect_string_leaves_filtered(args, false, &mut out);
    }
    out
}

/// Extract filesystem path arguments from MCP `params.arguments` for consistent Workspace Jail enforcement.
pub fn mcp_tool_paths(payload: &Value) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(args) = payload.pointer("/params/arguments") {
        collect_path_leaves(args, &mut out);
    }
    out
}

/// Extract proposed written content strings from MCP `params.arguments` for ASI06 memory poisoning checks.
pub(crate) fn mcp_tool_write_contents(payload: &Value) -> Vec<String> {
    match payload.pointer("/params/arguments") {
        Some(args) => crate::protocol::extract_write_contents(args),
        None => Vec::new(),
    }
}

fn collect_path_leaves(value: &Value, out: &mut Vec<String>) {
    const PATH_KEYS: &[&str] = &[
        "path",
        "file_path",
        "filepath",
        "file",
        "filename",
        "destination",
        "dest",
        "target",
        "source",
        "src",
        "from",
        "to",
        "uri",
        "dir",
        "directory",
    ];
    match value {
        Value::Object(map) => {
            for (k, v) in map {
                let lower = k.to_ascii_lowercase();
                if PATH_KEYS.contains(&lower.as_str()) {
                    if let Some(s) = v.as_str() {
                        let clean = s.strip_prefix("file://").unwrap_or(s).trim();
                        if !clean.is_empty() && !out.contains(&clean.to_string()) {
                            out.push(clean.to_string());
                        }
                    } else if let Some(arr) = v.as_array() {
                        for item in arr {
                            if let Some(s) = item.as_str() {
                                let clean = s.strip_prefix("file://").unwrap_or(s).trim();
                                if !clean.is_empty() && !out.contains(&clean.to_string()) {
                                    out.push(clean.to_string());
                                }
                            }
                        }
                    }
                } else {
                    collect_path_leaves(v, out);
                }
            }
        }
        Value::Array(items) => {
            for item in items {
                collect_path_leaves(item, out);
            }
        }
        _ => {}
    }
}

#[cfg(test)]
pub fn mcp_tool_candidates(payload: &Value) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(summary) = mcp_tool_command(payload) {
        out.push(summary);
    }
    if let Some(args) = payload.pointer("/params/arguments") {
        let mut leaves = Vec::new();
        collect_string_leaves(args, &mut leaves);
        for leaf in leaves {
            out.extend(ast::expand(&leaf));
            out.push(leaf);
        }
    }
    out
}

pub(crate) fn collect_string_leaves_filtered(
    value: &Value,
    skip_content: bool,
    out: &mut Vec<String>,
) {
    match value {
        Value::String(s) if !s.trim().is_empty() => out.push(s.clone()),
        Value::Array(items) => {
            for item in items {
                collect_string_leaves_filtered(item, skip_content, out);
            }
        }
        Value::Object(map) => {
            for (k, val) in map {
                if skip_content
                    && crate::protocol::FILE_CONTENT_KEYS.contains(&k.to_ascii_lowercase().as_str())
                {
                    continue;
                }
                collect_string_leaves_filtered(val, skip_content, out);
            }
        }
        _ => {}
    }
}

pub(crate) fn collect_string_leaves(value: &Value, out: &mut Vec<String>) {
    collect_string_leaves_filtered(value, false, out);
}
