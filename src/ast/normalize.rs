//! Semantic normalization for `rm` and `git` commands across all builds.

/// Normalize parsed arguments for high-risk commands (`rm`, `git`) so flag ordering,
/// split/long flags, and global options cannot bypass regex policy rules.
pub(super) fn normalize_semantic_command(tokens: &[String], out: &mut Vec<String>) {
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

pub(super) fn basename(cmd: &str) -> &str {
    cmd.rsplit('/').next().unwrap_or(cmd)
}

pub(super) fn unquote_token(value: &str) -> String {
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
