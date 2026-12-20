# Changelog — agent-gate

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Feature flag `ast` (`cargo build --features ast`): `tree-sitter-bash` expansion extracts pipeline
  stages, command/process substitution, `sh|bash|zsh|dash|ksh|ash|fish -c "…"` and `eval "…"`,
  then `policy::evaluate_any` evaluates the original command plus each extraction and keeps the most
  restrictive verdict (`block` > `ask` > `allow`). Applies to `hook`, `shell` and `mcp-proxy`.
  Default builds stay dependency-free (~1.5 MB vs ~2.9 MB with `ast`), ~0.4 ms overhead per hook.
- `Action::rank()` for comparing restrictiveness.
- Out-of-band approval: `approval.telegram` sends an Approve/Deny inline keyboard through the
  Telegram Bot API and blocks until a button is pressed or `timeout_secs` expires. Zero-daemon: a
  lock file serializes parallel hooks and the `getUpdates` offset is persisted in
  `~/.local/share/agent-gate/telegram-offset`. Fail closed on missing token, HTTP error, busy
  channel or timeout. The bot token is read from an env var and scrubbed from all output; the
  command is redacted before it leaves the machine; approvals write an
  `allow / approved out-of-band` audit record. Adds `ureq` (rustls, no OpenSSL) — default binary
  grows ~1 MB to ~2.6 MB.
- Integration test `ask_without_token_fails_closed`.

- `format` option (`auto` | `claude` | `generic`) in policy; `auto` detects Claude Code
  payloads (`hook_event_name` + `tool_name`) and prints native `permissionDecision` JSON.
- Claude Code hook output: `ask`/`block` return `permissionDecision` `ask`/`deny` on stdout
  with exit 0 so the agent shows the approval prompt in its own chat.
- `mcp-proxy -- <cmd>`: stdio JSON-RPC proxy that evaluates `tools/call` against the policy;
  blocked calls return a JSON-RPC error without reaching the MCP server (ask = block, fail closed).
- `wrap -- <agent>` and `shell`: set `SHELL` to a shim that evaluates `-c` commands before exec
  (best-effort — not a security boundary).
- `tests/cli.rs`: 9 integration tests using `CARGO_BIN_EXE_agent-gate` (no new dependencies).
- `tui` subcommand: browse the audit log with `ratatui` + `crossterm`
  (`j`/`k` scroll, `r` reload, `q` quit).
- CI: `build` matrix job on ubuntu, macOS Intel (13), macOS Apple Silicon (14), Windows.
- `release.yml`: pushing a `v*` tag builds four targets with `--features ast`, writes
  `SHA256SUMS.txt` and creates the GitHub release with generated notes.
- `CONTRIBUTING.md` and `CODE_OF_CONDUCT.md` for the public repo.

### Fixed

- Docs: replaced stray CJK characters with Thai wording.

### Changed

### Fixed

### Security

### Deprecated

### Removed

## [0.1.0] - 2026-12-20

### Added

- Initial project scaffold
