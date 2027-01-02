# Contributing

This project stays a single binary with no daemon and fails closed. A change that adds a
heavy dependency, adds a network call, or changes default behaviour needs a reason in the
PR.

## Setup

```sh
git clone https://github.com/UnknownDevBUG/agent-gate && cd agent-gate
cargo build
cargo test
./scripts/verify.sh --strict
```

`verify.sh` runs clippy with `-D warnings` and the test suite. A clippy warning fails it.

## Optional feature

```sh
cargo test --features ast
```

`ast` builds tree-sitter-bash and needs a C compiler. CI runs it on Linux only. Changes to
`src/ast/mod.rs` or `src/approval.rs` must be tested with the feature on.

## Pull requests

- One thing per PR. Commit messages in English or Thai, but say why.
- `./scripts/verify.sh` must pass.
- New logic with a branch, loop or parser needs a test.
- No secrets in logs. No `unwrap()` on outside input. Redact a command before it leaves the
  machine or goes into the audit log.
- Changing the policy schema or a default means updating `agent-gate.example.yaml`,
  `README.md` and `CHANGELOG.md` in the same PR.
- Do not commit `.env`, tokens, real audit logs or build output.

## Layout

| File | Purpose |
| --- | --- |
| `src/main.rs` | Entrypoint, multi-call `argv[0]` shim dispatch, policy resolution, and top-level command dispatch |
| `src/cli.rs` | `clap` CLI argument and subcommand definitions (`33` subcommands) |
| `src/cli_ops.rs` | CLI command handlers (`logs`, `show-config`, `audit-verify`, `scan*`, `proxy`, `sandbox`, `autonomy`, `tui`) |
| `src/hook.rs` | Provider-agnostic `PreToolUse` / `PostToolUse` hook runner, verdict emitter, and approval audit helper |
| `src/security.rs` | central fail-closed evaluation pipeline (`self_protect`, `workspace_only`, `ASI06`, `circuit_breaker`, policy, session taint) |
| `src/taint.rs` | cross-turn file-locked TTL session taint tracker (`UNTRUSTED_INPUT`, `SENSITIVE_READ`, Lethal Trifecta) |
| `src/config/mod.rs` | YAML policy schema v1 core types and defaults |
| `src/config/channels.rs` | Custom connector, approval (`local`/`telegram`), and webhook configuration types |
| `src/config/loader.rs` | Recursive `extends:` policy loader, config merge, and schema/downgrade linter |
| `src/config_allow.rs` | lock-safe first-match `allow` rule insertion (`agent-gate allow`) |
| `src/connector_hooks.rs` | JSON hook mutation and binary inspection for `hooks.<Event>` and Antigravity named-hook schemas |
| `src/connectors/mod.rs` | Data-driven `setup`, `unhook`, `mode`, `env`, and connector audit/repair orchestration |
| `src/connectors/specs.rs` | Built-in connector specifications, custom connector filtering, and hook command builders |
| `src/connectors/status.rs` | Live connector summary for TUI and `agent-gate status` dashboard output |
| `src/doctor/mod.rs` | Machine-wide guardrail health audit (`doctor --fix`), AIBOM (`doctor --bom`), and human/JSON reporting |
| `src/doctor/checks.rs` | Individual doctor checks (policy, pack staleness, mode/self-protect, OS lock, hooks, MCP, skills, audit chain) |
| `src/mcp_wrap.rs` | universal JSON, Zed JSONC, and Codex TOML MCP discovery and `mcp-wrap` / `--undo` |
| `src/packs.rs` | built-in policy packs (`default`, `strict`, `paranoid`) |
| `src/pkg_guard/mod.rs` | Package supply-chain guard (`check-pkg`, Level A offline + opt-in Level B live evaluation, `ASI04`) |
| `src/pkg_guard/parse.rs` | Shell package-install command extractor and specifier parser (`npm`, `pypi`, `cargo`, direct URLs) |
| `src/pkg_guard/typosquat.rs` | Offline Damerau-Levenshtein typosquatting and AI slopsquatting detector across npm, PyPI, and crates.io |
| `src/pkg_guard/registry.rs` | Opt-in live OSV.dev malware/CVE and official registry age/existence verifier with bounded HTTP reads |
| `src/policy/mod.rs` | `CompiledPolicy`, `rule.tool` filter, `Evaluation`, and rule hygiene linter |
| `src/policy/guards.rs` | `self_protect`, `ASI06` memory poisoning guard, symlink-safe workspace jail, and circuit breaker |
| `src/proctree.rs` | zero-spawn native parent process-tree & behavioral AI attribution (macOS `libSystem` / Linux `/proc`) |
| `src/protocol.rs` | universal PreToolUse & PostToolUse payload extraction and native response formatting |
| `src/alerts.rs` | best-effort webhook alerts (`generic`, `slack`, `discord`) with redaction |
| `src/lock.rs` | OS-level read-only / immutable policy lock (`lock` / `unlock`) |
| `src/lockfile/mod.rs` | `agent-gate.lock` deterministic schema, verification, diffing, and runtime hash check (`ASI04`) |
| `src/lockfile/collect.rs` | MCP config, `--probe` `tools/list` schema, and skill/instruction collector for `lockfile` |
| `src/mcp/mod.rs` | MCP stdio proxy lifecycle, client JSON-RPC batch enforcement, and `tools/call` gating |
| `src/mcp/server.rs` | MCP server stdout relay, `tools/list` rug-pull and lockfile drift checks, and output injection scans |
| `src/mcp_extract.rs` | JSON-RPC argument extraction and write-body isolation for MCP tools |
| `src/mcp_http/mod.rs` | loopback HTTP / Streamable-HTTP / SSE MCP proxy server (`mcp-http-proxy`) |
| `src/mcp_http/inspect.rs` | JSON-RPC and chunked SSE frame inspection for `mcp-http-proxy` |
| `src/proxy/mod.rs` | opt-in loopback reverse proxy (`agent-gate proxy` / `run --proxy`) lifecycle and routing |
| `src/proxy/http.rs` | raw HTTP/1.1 framing, chunked SSE streaming, and upstream relay |
| `src/proxy/dlp.rs` | outbound secret DLP (`HTTP 403`), gzip rejection (`HTTP 415`), and host allowlist |
| `src/proxy/usage.rs` | provider token usage extraction for Anthropic, OpenAI, Gemini, and Ollama |
| `src/proxy/tests.rs` | unit tests for proxy DLP, streaming, and ephemeral lifecycle |
| `src/broker.rs` | in-memory Secret Broker (`run --broker`, `ASI03`) replacing child env keys with `AG_TOK_*` dummy tokens |
| `src/catalog.rs` | single source of truth for shared domain catalogs (`SKIP_DIRS`, instruction surfaces, shims, AI process patterns, broker defaults) |
| `src/sandbox/mod.rs` | OS-level kernel sandbox orchestration (`sandbox --no-net` / `--allow-host`) |
| `src/sandbox/macos.rs` | macOS Seatbelt (`sandbox-exec`) profile builder and single-port egress restriction |
| `src/sandbox/linux.rs` | Linux `bubblewrap` (`bwrap`) sandbox argument builder and fail-closed guards |
| `src/sandbox/windows.rs` | Windows AppContainer + Job Objects sandbox planner, dry-run formatter, command quoting, and UTF-16 env builder |
| `src/sandbox/windows_acl.rs` | Windows (`cfg(windows)`) transient AppContainer profile lifecycle and RAII NTFS DACL guard |
| `src/sandbox/windows_win32.rs` | Windows (`cfg(windows)`) Win32 AppContainer process launch, network capability SIDs, and Job Object guard |
| `src/egress.rs` | ephemeral loopback HTTP `CONNECT` / HTTP egress bridge with SSRF and DNS-rebinding guards |
| `src/http_wire.rs` | shared `httparse`-backed HTTP/1.1 wire reader (bounded headers/body + chunked decoding) for `proxy` and `mcp-http-proxy` |
| `src/impact.rs` | OWASP Agentic Top 10 (`ASI01`–`ASI10`) classification, blast-radius impact, and Posture Grade (`A`–`F`) |
| `src/report/mod.rs` | Security & token report data aggregation (`generate`, `build_report`, OWASP buckets, `run`) |
| `src/report/render.rs` | Text, CSV, Markdown, SARIF 2.1.0, and headless-browser PDF report renderers |
| `src/report_html.rs` | print-ready A4 HTML audit report generator (Booktabs layout, inline SVG, `script-src 'none'`) |
| `src/shell.rs` | `wrap` / `run` and `shell` shim (`-c`, script files, piped `-s`, startup env scrub) |
| `src/shield.rs` | vendor-agnostic Universal PATH Shield (`shield enable\|disable\|status`, behavioral `auto`/`non-tty`/`all` modes, multi-call `argv[0]` dispatch) |
| `src/ast/mod.rs` | Shell expansion entrypoint, fallback tokenizer, and launcher prefix unwrapping |
| `src/ast/normalize.rs` | Semantic `rm`/`git` normalization across all builds and quote/hex token unquoting |
| `src/ast/parser.rs` | Optional `tree-sitter-bash` AST visitor (`--features ast`) for pipes, substitutions, heredocs, and `eval` |
| `src/approval.rs` | Telegram and local approval dispatcher (lease -> Telegram -> desktop dialog), fails closed |
| `src/approval_local.rs` | native OS desktop approval dialog (macOS/Linux/Windows) and SHA-256 temporary approval leases |
| `src/approval_queue.rs` | zero-daemon file-backed pending approval queue and live banner for `agent-gate tui` (`y`/`t`/`n`) |
| `src/audit/mod.rs` | Hash-chained SHA-256 audit JSONL append, OS kernel `File::try_lock()`, and chain verification |
| `src/audit/prune.rs` | Atomic JSONL log pruning (with `audit-rotate` checkpoint) and O(1) reverse-seek `tail` |
| `src/audit/redact.rs` | Single-pass `RegexSet` secret redaction before logs, alerts, or terminal output |
| `src/scan/mod.rs` | single-pass `RegexSet` secret/injection/Unicode scanner (`scan`, `scan-installed`, `scan-repo`, `scan_text`) |
| `src/scan/deps.rs` | static dependency manifest and build-hook scanner (`package.json`, `setup.py`, `pyproject.toml`, `build.rs`) |
| `src/scan/discover.rs` | vendor-agnostic structural discovery for dot-dir configs (JSON/JSONC/TOML), skills, hooks, and MCP servers |
| `src/traffic.rs` | traffic JSONL ledger, local session log reader, `[BG]` idle-burn summaries |
| `src/tui/mod.rs` | Live Monitor terminal lifecycle (`TerminalGuard`), event loop, and tab key dispatch |
| `src/tui/state.rs` | Live Monitor state (`AppState`), streaming `BufReader` audit loader, filtering, and settings/quick-allow mutations |
| `src/tui/guard.rs` | Live Monitor `[1] Guard` tab panels, live event table, detail pane, and shared agent/action styles |
| `src/tui/tokens.rs` | Live Monitor shared tab bar and `[2] Tokens & Traffic` 2-pane token and `[BG]` idle-burn view |
| `src/tui/settings.rs` | Live Monitor `[3] Settings` tab and `?` Help & About modal overlay |
| `src/tui/report.rs` | Live Monitor `[4] Report` tab (Posture Grade, OWASP summary, in-TUI export) and shared keybinding footer |
| `src/undo.rs` | lightweight SHA-256 content-addressed workspace snapshots and rollback (`agent-gate undo`, `ASI08`) |

## Branch Protection & Review

- `main` is protected: external contributors cannot push directly to `main` and must open a Pull Request from a fork or feature branch.
- Every PR requires:
  - Passing CI checks (`verify`, `secrets` gitleaks scan, and 4-OS `build` matrix).
  - Review and approval from a code owner (see `.github/CODEOWNERS`, `@UnknownDevBUG`).
  - Completion of the PR checklist (`.github/pull_request_template.md`).
- Release tags (`v*`) are immutable via repository ruleset (`protect-release-tags`).
- PRs are merged via **Squash & Merge** only to keep `main` history linear.

## License & Attribution

A PR is accepted under the **Apache-2.0** license, matching [LICENSE](LICENSE) and [NOTICE](NOTICE).
Any fork or derivative redistribution must retain `LICENSE` and `NOTICE` per Apache-2.0 Section 4(d).
