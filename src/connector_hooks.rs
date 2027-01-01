//! Low-level JSON hook config mutation and inspection helpers for `connectors.rs`.
//!
//! Supports standard `hooks.<Event>` arrays (Claude Code, Cursor, Gemini CLI, Codex CLI,
//! Windsurf, custom connectors) as well as named top-level hook blocks (`agent-gate.<Event>`)
//! used by Antigravity (`~/.gemini/config/hooks.json`).

use std::path::Path;

use serde_json::{json, Map, Value};

use crate::config::HookStyle;
use crate::connectors::ConnectorSpec;

const NAMED_HOOK_KEY: &str = "agent-gate";

pub(crate) fn is_agent_gate_entry(val: &Value) -> bool {
    val.to_string().contains("agent-gate")
}

fn event_container<'a>(spec: &ConnectorSpec, root: &'a Value) -> Option<&'a Value> {
    if spec.antigravity_schema {
        root.get(NAMED_HOOK_KEY)
    } else {
        root.get("hooks")
    }
}

fn event_container_mut<'a>(
    spec: &ConnectorSpec,
    root: &'a mut Value,
) -> Option<&'a mut Map<String, Value>> {
    let key = if spec.antigravity_schema {
        NAMED_HOOK_KEY
    } else {
        "hooks"
    };
    let obj = root.as_object_mut()?;
    let entry = obj.entry(key).or_insert_with(|| Value::Object(Map::new()));
    if !entry.is_object() {
        *entry = Value::Object(Map::new());
    }
    entry.as_object_mut()
}

pub(crate) fn has_hook(spec: &ConnectorSpec, root: &Value) -> bool {
    event_container(spec, root)
        .and_then(|h| h.get(&spec.event))
        .and_then(Value::as_array)
        .is_some_and(|arr| arr.iter().any(is_agent_gate_entry))
}

pub(crate) fn has_post_hook(spec: &ConnectorSpec, root: &Value) -> bool {
    let Some(ev) = spec.post_event.as_deref() else {
        return false;
    };
    event_container(spec, root)
        .and_then(|h| h.get(ev))
        .and_then(Value::as_array)
        .is_some_and(|arr| arr.iter().any(is_agent_gate_entry))
}

pub(crate) fn hook_binary_exists(spec: &ConnectorSpec, root: &Value) -> bool {
    let Some(arr) = event_container(spec, root)
        .and_then(|h| h.get(&spec.event))
        .and_then(Value::as_array)
    else {
        return false;
    };
    for item in arr {
        if let Some(cmd) = extract_hook_command(item) {
            if !cmd.contains("agent-gate") {
                continue;
            }
            let first = first_executable_token(cmd);
            if first == "agent-gate" {
                return true;
            }
            if !first.is_empty() && Path::new(&first).exists() {
                return true;
            }
        }
    }
    false
}

pub(crate) fn sync_nested_matcher(
    spec: &ConnectorSpec,
    root: &mut Value,
    event: &str,
    expected: &str,
) -> bool {
    let key = if spec.antigravity_schema {
        NAMED_HOOK_KEY
    } else {
        "hooks"
    };
    let Some(arr) = root
        .get_mut(key)
        .and_then(|h| h.get_mut(event))
        .and_then(Value::as_array_mut)
    else {
        return false;
    };
    let mut changed = false;
    for item in arr.iter_mut() {
        if !is_agent_gate_entry(item) {
            continue;
        }
        if let Some(obj) = item.as_object_mut() {
            if obj.get("matcher").and_then(Value::as_str) != Some(expected) {
                obj.insert("matcher".to_string(), json!(expected));
                changed = true;
            }
        }
    }
    changed
}

pub(crate) fn sync_hook_command(
    spec: &ConnectorSpec,
    root: &mut Value,
    event: &str,
    command: &str,
) -> bool {
    let key = if spec.antigravity_schema {
        NAMED_HOOK_KEY
    } else {
        "hooks"
    };
    let Some(arr) = root
        .get_mut(key)
        .and_then(|h| h.get_mut(event))
        .and_then(Value::as_array_mut)
    else {
        return false;
    };
    let mut changed = false;
    for item in arr.iter_mut() {
        if !is_agent_gate_entry(item) {
            continue;
        }
        if let Some(obj) = item.as_object_mut() {
            if obj.get("command").and_then(Value::as_str).is_some() {
                if obj.get("command").and_then(Value::as_str) != Some(command) {
                    obj.insert("command".to_string(), json!(command));
                    changed = true;
                }
                continue;
            }
            if let Some(inner) = obj.get_mut("hooks").and_then(Value::as_array_mut) {
                for h in inner.iter_mut() {
                    if let Some(hobj) = h.as_object_mut() {
                        if hobj
                            .get("command")
                            .and_then(Value::as_str)
                            .is_some_and(|c| c.contains("agent-gate") && c != command)
                        {
                            hobj.insert("command".to_string(), json!(command));
                            changed = true;
                        }
                    }
                }
            }
        }
    }
    changed
}

pub(crate) fn install_hook(spec: &ConnectorSpec, root: &mut Value, command: &str) -> bool {
    let need_pre = !has_hook(spec, root);
    let need_post = spec.post_event.is_some() && !has_post_hook(spec, root);
    if !need_pre && !need_post {
        return false;
    }
    if spec.cursor_schema {
        if let Some(obj) = root.as_object_mut() {
            if !obj.contains_key("version") {
                obj.insert("version".to_string(), json!(1));
            }
        }
    }
    let Some(hooks_map) = event_container_mut(spec, root) else {
        return false;
    };

    if need_pre {
        let entry = if spec.cursor_schema {
            json!({
                "command": command,
                "timeout": 60,
                "failClosed": true
            })
        } else if spec.windsurf_schema {
            json!({
                "name": "agent-gate",
                "command": command,
                "enabled": true,
                "show_output": true
            })
        } else {
            match spec.style {
                HookStyle::Flat => json!({ "command": command }),
                HookStyle::Nested => json!({
                    "matcher": spec.matcher.as_deref().unwrap_or(".*"),
                    "hooks": [{ "type": "command", "command": command }]
                }),
            }
        };

        let list = hooks_map
            .entry(spec.event.clone())
            .or_insert_with(|| Value::Array(Vec::new()));
        if !list.is_array() {
            *list = Value::Array(Vec::new());
        }
        list.as_array_mut().expect("array").push(entry);
    }

    if need_post {
        if let Some(post_ev) = spec.post_event.as_ref() {
            let post_entry = json!({
                "matcher": spec.post_matcher.as_deref().unwrap_or(".*"),
                "hooks": [{ "type": "command", "command": command }]
            });
            let list = hooks_map
                .entry(post_ev.clone())
                .or_insert_with(|| Value::Array(Vec::new()));
            if !list.is_array() {
                *list = Value::Array(Vec::new());
            }
            list.as_array_mut().expect("array").push(post_entry);
        }
    }
    true
}

pub(crate) fn remove_hook(spec: &ConnectorSpec, root: &mut Value) -> bool {
    if spec.antigravity_schema {
        return root
            .as_object_mut()
            .and_then(|obj| obj.remove(NAMED_HOOK_KEY))
            .is_some();
    }
    let Some(hooks) = root.get_mut("hooks").and_then(Value::as_object_mut) else {
        return false;
    };
    let mut changed = false;
    for ev in std::iter::once(spec.event.as_str()).chain(spec.post_event.as_deref()) {
        if let Some(arr) = hooks.get_mut(ev).and_then(Value::as_array_mut) {
            let before = arr.len();
            arr.retain(|item| !is_agent_gate_entry(item));
            if arr.len() != before {
                changed = true;
            }
        }
    }
    changed
}

fn extract_hook_command(item: &Value) -> Option<&str> {
    if let Some(s) = item.get("command").and_then(Value::as_str) {
        return Some(s);
    }
    item.get("hooks")
        .and_then(Value::as_array)
        .and_then(|a| a.first())
        .and_then(|h| h.get("command"))
        .and_then(Value::as_str)
}

/// Skip leading POSIX `KEY=VALUE` env assignments (e.g. `AGENT_GATE_AGENT=codex`) and return
/// the executable binary token, preserving quoted paths with spaces.
pub(crate) fn first_executable_token(cmd: &str) -> String {
    let mut rest = cmd.trim_start();
    loop {
        let (tok, next_rest) = next_shell_token(rest);
        if tok.is_empty() {
            return String::new();
        }
        let is_env_assign = tok.split_once('=').is_some_and(|(k, _)| {
            !k.is_empty() && k.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        });
        if is_env_assign {
            rest = next_rest.trim_start();
            continue;
        }
        return tok;
    }
}

fn next_shell_token(input: &str) -> (String, &str) {
    let mut out = String::new();
    let mut idx = 0usize;
    let bytes = input.as_bytes();
    let mut in_single = false;
    let mut in_double = false;
    let mut chars = input.char_indices().peekable();
    while let Some((i, c)) = chars.next() {
        idx = i + c.len_utf8();
        if in_single {
            if c == '\'' {
                in_single = false;
            } else {
                out.push(c);
            }
        } else if in_double {
            if c == '"' {
                in_double = false;
            } else if c == '\\' {
                if let Some((ni, nc)) = chars.next() {
                    idx = ni + nc.len_utf8();
                    out.push(nc);
                }
            } else {
                out.push(c);
            }
        } else {
            match c {
                '\'' => in_single = true,
                '"' => in_double = true,
                '\\' => {
                    if let Some((ni, nc)) = chars.next() {
                        idx = ni + nc.len_utf8();
                        out.push(nc);
                    }
                }
                ch if ch.is_whitespace() => {
                    idx = i;
                    break;
                }
                ch => out.push(ch),
            }
        }
    }
    let rest = if idx <= bytes.len() {
        &input[idx..]
    } else {
        ""
    };
    (out, rest)
}
