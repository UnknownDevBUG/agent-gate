# Changelog — agent-gate

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.5.0] - 2026-12-20

### Added

- **`htop`-style live TUI (`src/tui.rs`):**
  - Auto-refreshes every 500ms on audit log changes (`p` pause/resume).
  - Top 3-column telemetry header: action rate gauges (`BLK`/`ASK`/`ALW`) + live process RSS /
    policy mode, per-agent/provider activity breakdown, and live connector + MCP shield status.
  - Process-list style table with color-coded `AGENT`, `TOOL`, `ACT`, `RULE`, `MS`, and `COMMAND`
    columns plus `a` agent filter and classic `htop` footer bar.
- **Provider & latency telemetry in `audit.jsonl`:** backward-compatible `source`, `agent`,
  `tool`, and `latency_ms` fields recorded across `hook`, `mcp-proxy`, `shell`, and `approval`.
- **README visual showcase & real resource benchmarks:** embedded live `assets/tui-htop.png`
  screenshot and measured latency, peak RSS, TUI RSS/CPU, binary size, and zero-idle footprint.
- **Complete project documentation (`docs/`):** filled `docs/ux/README.md`, `docs/data/README.md`,
  `docs/api/README.md`, `docs/product/quality-attributes.md`, and `docs/product/research.md`,
  bringing `docs/README.md` to 100% coverage for all applicable categories.

## [0.4.0] - 2026-12-20

### Added

- **Universal provider-agnostic hook engine (`src/protocol.rs`):**
  - `auto_extract: true` (default) recursively extracts executable commands, file paths, and
    URLs from any JSON hook payload shape (`command`, `tool_input.*`, `tool_info.command_line`,
    `input.cmd`, `params.arguments`, or unknown future schemas) so unrecognized providers never
    fail open.
  - `format: auto` now emits native hook JSON for **Claude Code** (`permissionDecision`),
    **Cursor** (`{"permission": "allow"|"ask"|"deny"}`), and **Gemini CLI**
    (`{"decision": "allow"|"deny"}`), and falls back to universal exit code `2` + stderr for
    Windsurf, Codex, Copilot, and any other provider.
- **Universal MCP auto-discovery & wrapping (`src/mcp_wrap.rs`, `agent-gate mcp-wrap` / `setup --mcp`):**
  - Scans project and user config directories for any JSON file containing `mcpServers` or
    `servers` and wraps stdio MCP servers with `agent-gate mcp-proxy --` (idempotent, `.bak`
    backup, `--undo` to restore cleanly).
- **Data-driven extensible connector registry (`src/connectors.rs`):**
  - Built-in connectors for **Claude Code**, **Cursor** (with `"failClosed": true`),
    **Gemini CLI**, and **Windsurf** (`~/.codeium/windsurf/hooks.json`).
  - User-defined `connectors:` in `agent-gate.yaml` so any future AI agent can be automated
    without modifying Rust code.
  - `agent-gate status` now reports universally discovered MCP configs and wrapped counts.
- **Universal CLI shell guard:** `agent-gate run -- <any-agent>` (alias of `wrap`) and
  `agent-gate env` (`eval "$(agent-gate env)" && ag <any-agent>`).

## [0.3.0] - 2026-12-20

### Added

- **One-line installer (`install.sh`):** detects macOS (Apple Silicon/Intel) and Linux x86_64,
  downloads the latest `--features ast` release binary, verifies `SHA256SUMS.txt` (fail closed),
  and installs to `~/.local/bin/agent-gate`.
- **Zero-touch connector automation (`src/connectors.rs`):**
  - `agent-gate setup [--pack strict|default|paranoid] [--mode observe|enforce] [--agent all|claude|cursor|gemini] [--dry-run]`
    auto-discovers Claude Code, Cursor, and Gemini CLI, backs up existing JSON configs, and
    injects idempotent hook entries.
  - `agent-gate unhook` cleanly removes only `agent-gate` hook entries.
  - `agent-gate mode <observe|enforce>` switches policy mode in place while preserving comments.
  - `agent-gate status` displays policy state, hooked connectors, channels, and audit summary.
- **Built-in policy packs (`src/packs.rs`):** `default`, `strict`, and `paranoid` selectable
  from `setup --pack` and `init --pack`.
- **Built-in self-protection (`self_protect: true` by default):** blocks agent attempts to
  modify/delete `agent-gate.yaml`, agent hook configs, or `audit.jsonl`, or disable guardrails
  via `agent-gate unhook` / `agent-gate mode observe`.
- **MCP `tools/call` output scanning:** inspects tool responses for indirect prompt injection
  and invisible Unicode smuggling, blocking high-severity findings in `enforce` mode with a
  JSON-RPC `-32000` error before they enter LLM context.
- **`scan-installed` subcommand:** auto-discovers and scans installed agent skill, hook, and
  MCP config locations on the machine while skipping noisy log/cache directories.
- Automatic policy path fallback to `~/.config/agent-gate.yaml` when `./agent-gate.yaml` is
  not present.

## [0.2.1] - 2026-12-20

### Fixed

- Pass `--repo "$GITHUB_REPOSITORY"` to `gh release create` in `.github/workflows/release.yml`
  so the `publish` job works without a git checkout.
- Assemble fake `Authorization` headers at runtime in tests to avoid `gitleaks` false positives.

## [0.2.0] - 2026-12-20

### Security

- **Telegram approval spoofing fix:** `scan_updates` now verifies `callback_query.message.chat.id`
  against `approval.telegram.chat_id`, supports optional `allowed_user_ids`, and replaces the
  predictable `ts-pid` nonce with a 64-bit OS-entropy nonce.
- **Stderr secret redaction fix:** generic `Action::Ask` messages now redact the command before
  printing to stderr.
- **Expanded redaction and scanner coverage:** `audit::redact` and `scan` now use `OnceLock`
  compiled patterns and catch quoted `key="value"` secrets, URL credentials (`user:pass@`),
  Anthropic (`sk-ant-`), fine-grained GitHub (`github_pat_`), Slack (`xox*-`), Telegram bot
  tokens, and invisible Unicode / Tag-block / BiDi prompt-injection smuggling.
- **Hardened shell AST expansion (`--features ast`):** extracts arguments directly from
  tree-sitter nodes, closing bypasses via multi-flag shells (`bash -x -c`), absolute paths
  (`/bin/bash -c`), ANSI-C quotes (`$'...'`), trailing positional args, and transparent
  wrappers (`sudo`, `env`, `command`, `exec`, `nohup`, `time`).
- **MCP proxy defense-in-depth:** extracts nested string arguments from `tools/call` for AST
  evaluation, locks stdout across the relay thread to prevent JSON-RPC line interleaving, and
  inspects `tools/list` responses for mid-session tool rug pulls and hidden prompt injection.

### Added

- `alerts.webhook` configuration (`generic`, `slack`, `discord` formats) for best-effort
  redacted notifications on configured actions (URL read from env var and scrubbed on error).
- `check` subcommand to validate policy YAML, compile regexes, warn on duplicate/shadowed
  rules, check world-writable policy permissions, and check referenced env vars.
- `eval <cmd> [--tool T]` subcommand to dry-run commands and inspect AST sub-command expansion.
- `init [--output F] [--mode M] [--force]` subcommand to generate a starter policy.
- Optional `rule.tool` filter and `extra_paths` fallback list in policy YAML for gating
  non-shell tools (e.g. `Write`, `Edit`, `WebFetch`).
- `logs --action <action>` and `--json` flags, plus human-readable UTC timestamps.
- `show-config` now prints clean YAML (or JSON with `--json`).
- Upgraded `tui` with newest-first ordering, UTC timestamps, color-coded actions, `f` action
  filter, `/` live search, bottom detail pane, and RAII terminal restore guard.
- Release workflow build provenance signing via `actions/attest-build-provenance@v2`.
- `CompiledPolicy` to compile rule regexes once instead of per command/candidate.
- Feature flag `ast` (`cargo build --features ast`) with `tree-sitter-bash` expansion.
- Out-of-band Telegram approval (`approval.telegram`) with lock file, persisted offset,
  long-polling, and message button cleanup on resolution/timeout.
- `format` option (`auto` | `claude` | `generic`) and Claude Code native `permissionDecision`.
- `mcp-proxy`, `wrap`, `shell`, `tui`, and cross-platform CI + release workflows.
- English `USAGE.md`, `SECURITY.md`, `CONTRIBUTING.md`, and `CODE_OF_CONDUCT.md`.

### Changed

- Split `src/main.rs` into focused modules (`src/mcp.rs`, `src/shell.rs`, `src/alerts.rs`).
- `audit::prune` now checks the first line in O(1) before reading the log and rewrites
  atomically via temp file + rename.
- `README.md` rewritten as a plain CLI manual with image banner, badges, and Star History.
- `scripts/verify.sh` now runs `clippy` and `test` for both default and `--features ast`.

### Fixed

- `shell` flag parser no longer misinterprets long flags containing `c` (such as `--norc`) as
  `-c`.
- `wrap` now guards against infinite shell recursion when invoked inside an already-wrapped
  shell.
- `.env.example` aligned with `TELEGRAM_BOT_TOKEN` and `AGENT_GATE_WEBHOOK_URL`.
- Docs: replaced stray CJK characters with Thai wording.

## [0.1.0] - 2026-12-20

### Added

- Initial project scaffold
