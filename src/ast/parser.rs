//! Optional `tree-sitter-bash` AST visitor (`#[cfg(feature = "ast")]`).

#![cfg(feature = "ast")]

use super::normalize::{basename, normalize_semantic_command, unquote_token};
use super::{extract_env_split_string, unwrap_prefixes, MAX_DEPTH, SHELLS};

pub(super) fn collect(
    parser: &mut tree_sitter::Parser,
    source: &str,
    depth: usize,
    out: &mut Vec<String>,
) {
    if depth > MAX_DEPTH || source.trim().is_empty() {
        return;
    }
    let Some(tree) = parser.parse(source, None) else {
        return;
    };
    visit(parser, tree.root_node(), source, depth, out);
}

fn visit(
    parser: &mut tree_sitter::Parser,
    node: tree_sitter::Node<'_>,
    source: &str,
    depth: usize,
    out: &mut Vec<String>,
) {
    if depth > MAX_DEPTH {
        return;
    }
    if node.kind() == "redirected_statement" {
        extract_shell_heredoc(parser, node, source, depth, out);
    }
    if node.kind() == "command" {
        let text = node_text(node, source).trim().to_string();
        if !text.is_empty() {
            let tokens = command_tokens(node, source);
            // Emit unquoted/de-obfuscated command (e.g. `r'm' -rf /` -> `rm -rf /`).
            if !tokens.is_empty() {
                let rejoined = tokens.join(" ");
                if rejoined != text {
                    out.push(rejoined);
                }
            }
            // Extract `env -S "<cmd>"` payload before prefix unwrapping discards it.
            if let Some(env_s) = extract_env_split_string(&tokens) {
                out.push(env_s.clone());
                collect(parser, &env_s, depth + 1, out);
            }
            let unwrapped = unwrap_prefixes(&tokens);

            // Emit unwrapped command (e.g. `sudo rm -rf /` -> `rm -rf /`) so anchored rules match.
            if unwrapped.len() < tokens.len() && !unwrapped.is_empty() {
                out.push(unwrapped.join(" "));
            }
            // Normalize absolute binary paths (e.g. `/bin/rm -rf /` -> `rm -rf /`).
            if let Some((first, rest)) = unwrapped.split_first() {
                if first.contains('/') {
                    let base = basename(first);
                    if !base.is_empty() {
                        let normalized = if rest.is_empty() {
                            base.to_string()
                        } else {
                            format!("{base} {}", rest.join(" "))
                        };
                        out.push(normalized);
                    }
                }
            }
            normalize_semantic_command(unwrapped, out);
            if let Some(inner) = nested_script(unwrapped) {
                collect(parser, &inner, depth + 1, out);
            }
            out.push(text);
        }
    }
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        visit(parser, child, source, depth + 1, out);
    }
}

fn node_text<'a>(node: tree_sitter::Node<'_>, source: &'a str) -> &'a str {
    node.utf8_text(source.as_bytes()).unwrap_or_default()
}

/// Extract the command name and argument words from a tree-sitter `command` node.
fn command_tokens(command_node: tree_sitter::Node<'_>, source: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut cursor = command_node.walk();
    for child in command_node.named_children(&mut cursor) {
        match child.kind() {
            "variable_assignment"
            | "file_redirect"
            | "heredoc_redirect"
            | "herestring_redirect" => {
                continue;
            }
            "command_name" => {
                let raw = node_text(child, source).trim();
                if !raw.is_empty() {
                    tokens.push(unquote_token(raw));
                }
            }
            _ => {
                let raw = node_text(child, source).trim();
                if !raw.is_empty() {
                    tokens.push(unquote_token(raw));
                }
            }
        }
    }
    tokens
}

/// Extract the nested script from `eval ...` or `sh|bash|zsh|... [flags] -c <script>`.
fn nested_script(tokens: &[String]) -> Option<String> {
    let (first, args) = tokens.split_first()?;
    let base = basename(first);

    if base == "eval" {
        if args.is_empty() {
            return None;
        }
        return Some(args.join(" "));
    }

    if !SHELLS.contains(&base) {
        return None;
    }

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
                // Handle POSIX `sh -c -- 'cmd'` as well as `sh -c 'cmd'`.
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
        // Positional script filename (not `-c`), stop scanning flags.
        return None;
    }
    None
}

/// Inspect heredoc bodies fed directly into a shell (`bash <<'EOF'\n...\nEOF`).
fn extract_shell_heredoc(
    parser: &mut tree_sitter::Parser,
    node: tree_sitter::Node<'_>,
    source: &str,
    depth: usize,
    out: &mut Vec<String>,
) {
    let mut is_shell_cmd = false;
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        if child.kind() == "command" {
            let tokens = command_tokens(child, source);
            let unwrapped = unwrap_prefixes(&tokens);
            if let Some(first) = unwrapped.first() {
                if SHELLS.contains(&basename(first)) {
                    is_shell_cmd = true;
                }
            }
        }
    }
    if !is_shell_cmd {
        return;
    }
    let mut cursor2 = node.walk();
    for child in node.named_children(&mut cursor2) {
        if child.kind() == "heredoc_redirect" {
            let mut hcursor = child.walk();
            for hchild in child.named_children(&mut hcursor) {
                if hchild.kind() == "heredoc_body" {
                    let body = node_text(hchild, source).trim();
                    if !body.is_empty() {
                        collect(parser, body, depth + 1, out);
                    }
                }
            }
        }
    }
}
