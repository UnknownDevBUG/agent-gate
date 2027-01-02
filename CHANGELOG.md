# Changelog: agent-gate

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [2.3.0] - 2027-01-02

### Added

- **Package Supply-Chain Guard (`agent-gate check-pkg`, `supply_chain:`, `src/pkg_guard/`, `src/scan/deps.rs`, OWASP `ASI04`):**
  - **Level A (Always-On Offline, `< 0.1 ms`, zero network):** Automatically inspects `npm`/`pnpm`/`yarn`/`bun`/`npx`/`pip`/`uv`/`uvx`/`cargo` install commands in the central evaluation pipeline for typosquatting/AI slopsquatting (Damerau-Levenshtein across top npm, PyPI, and Cargo packages -> `ask` `pkg-typosquat`) and direct URL/git installs (`pkg-direct-url`). Adds `ask-ephemeral-pkg-exec` (`npx -y`, `uvx`, `bunx`) to the `strict` pack and expands `agent-gate shield` default shims to include package managers (`npm`, `npx`, `pnpm`, `yarn`, `pip`, `pip3`, `uv`, `uvx`, `cargo`, `brew`).
  - **Level B (Opt-in Live Verification):** Adds `agent-gate check-pkg <npm|pypi|cargo> <pkg> [--offline] [--min-age-days N] [--json]` and opt-in `supply_chain.verify: true` to query OSV.dev (`MAL-*` malware and High/Critical CVEs -> `block`) and official registries (non-existent hallucinated packages `404` -> `block`, newly published packages `< 30d` -> `ask`).
  - **Manifest & Install-Hook Scanning (`src/scan/deps.rs`):** Expands `agent-gate scan-repo` to inspect `package.json` (`preinstall`/`install`/`postinstall`/`prepare` escalating to `High` on shell/network/secret access, plus direct URL/git deps), `setup.py`, `pyproject.toml`, and `build.rs`.

## [2.2.1] - 2027-01-02

### Changed

- **ADLC Clean-Code Refactor & Zero-Legacy LOC Enforcement (`src/cli.rs`, `src/hook.rs`, `src/tui/`, `src/ast/`, `src/config/`, `src/policy/`, `src/audit/`, `src/connectors/`, `src/doctor/`, `src/report/`, `src/mcp/`, `src/sandbox/`, `scripts/version-check.py`):**
  - Eliminated all `11` legacy file exceptions and all `10` legacy function exceptions across the entire codebase: `100%` of non-test Rust source files are now `<= 500` LOC and `100%` of production functions are `<= 120` LOC.
  - Split `main.rs`, `tui.rs`+`tui_views.rs`, `ast.rs`, `config.rs`, `policy.rs`, `audit.rs`, `connectors.rs`, `doctor.rs`, `report.rs`, and `mcp.rs` into domain submodules; collapsed repeated launcher flag loops (`ast::unwrap_prefixes`), config merge branches (`config::merge_configs`), and Win32 error checks (`win32_ok`/`win32_status`); split `impact::classify_rule`, `mcp_http::handle_connection`, and `sandbox/macos::build_profile`.
  - Removed `legacy_ceilings` and `legacy_fn_ceilings` from `scripts/version-check.py` so every file (`<= 500` LOC) and function (`<= 120` LOC) is enforced uniformly with zero exceptions in CI.

## [2.2.0] - 2027-01-02

### Added

- **Windows Native Kernel Sandbox (`src/sandbox/windows.rs`, `src/sandbox/windows_acl.rs`, `src/sandbox/windows_win32.rs`, [#29](https://github.com/UnknownDevBUG/agent-gate/issues/29)):**
  - Enforces OS-level isolation on Windows via transient per-run AppContainer profiles (Low-Box SID), `PROTECTED_DACL_SECURITY_INFORMATION` sealed DACLs for workspace `.env`/private keys, credential directories, and read-only policy/hook files (restored verbatim via RAII on exit), Job Objects (`KILL_ON_JOB_CLOSE`, `DIE_ON_UNHANDLED_EXCEPTION`, no breakaway, UI restrictions) assigned before `ResumeThread`, and zero-capability `--no-net` network blocking.
  - Adds target-only `windows-sys 0.61` (`cfg(windows)` only; zero new transitive crates in `Cargo.lock`) and real Windows CI AppContainer integration tests (`tests/cli.rs::windows_appcontainer_sandbox_enforces_isolation`).

## [2.1.2] - 2027-01-02

### Added

- **PATH Binary Shadow Check (`src/doctor.rs`, `src/proctree.rs`, `scripts/release.sh`):** `agent-gate doctor` warns if multiple distinct `agent-gate` binaries exist on `PATH` (preventing stale copies from shadowing upgrades), and `scripts/release.sh` syncs `~/.cargo/bin/agent-gate` when present.
- **Doc Sync Recurrence Guards (`scripts/version-check.py`):** Verifies `UC-NN` alignment between `docs/testing/traceability-matrix.md` and `docs/product/README.md`, and checks that all core top-level policy sections (`autonomy`, `approval`, `shield`, `taint`, `broker`, `sandbox`, `traffic`, `audit`) stay documented in `README.md`.

### Fixed

- **macOS Approval Dialog Visibility (`src/approval_local.rs`):** Added `display notification ... sound name "Ping"` and `activate` before `display dialog` so approval prompts come to the foreground with an audible alert instead of hiding behind active windows.
- **Shield Self-Hook Loop Prevention (`src/shield.rs`, `src/proctree.rs`):** Exempted strict `sh -c 'agent-gate ... hook'` wrapper invocations (with zero shell metacharacters) from PATH Shield double-gating so IDE hooks do not trip `circuit-breaker`.

## [2.1.1] - 2027-01-02

### Fixed

- **Linux CI `clippy -D warnings` (`src/approval_local.rs`):** Gated `parse_dialog_choice` with `#[cfg(any(target_os = "macos", test))]` so non-macOS `clippy -D warnings` builds pass with zero `dead_code` warnings.

## [2.1.0] - 2027-01-01

### Added

- **Live In-TUI Approval (`src/approval_queue.rs`, `src/tui.rs`, `src/policy.rs`):**
  - Open `agent-gate tui` in a human terminal to answer pending `ASK` prompts directly on any tab (`y` Allow Once, `t` Allow 15m, `n` Deny). Uses `0700`/`0600` queue files under `~/.local/share/agent-gate/pending/` protected by `self_protect`, works over SSH/tmux, and fails closed on timeout or exit.
- **Local Desktop Approval & 15m Leases (`src/approval_local.rs`, `src/approval.rs`, `src/packs.rs`):**
  - Adds `approval.local: auto` (enabled in starter packs) to show serialized native OS dialogs (macOS `/usr/bin/osascript` via `argv`, Linux `zenity`/`kdialog`, Windows `MessageBox`) with `Deny`, `Allow Once`, and `Allow 15m` leases (`approval-leases.json`, SHA-256 bound, symlink-rejected). Falls back from Telegram when unavailable, and fails closed in SSH, CI, and headless sessions.
- **One-Step Human Auto-Relock & Expanded TUI Settings (`src/lock.rs`, `src/config_allow.rs`, `src/tui.rs`, `src/tui_views.rs`):**
  - Verified human terminals (`isatty(0)` with no AI ancestors) can save TUI settings (`s`), Quick-Allow (`A`), or run `allow`/`mode`/`autonomy` on OS-locked policies in one step using a panic-safe `RelockGuard`, `/usr/bin/chflags`, and shared atomic policy writes. Non-TTY and AI callers stay blocked.
  - Adds `autonomy` (`l0`-`l3`) and `approval.local` (`off`/`auto`) to TUI `[3] Settings`.
- **One-Command Onboarding (`agent-gate setup --all`, `src/connectors.rs`, `src/main.rs`):**
  - Configures an `enforce` policy, native hooks, MCP wrappers, PATH Shield, and OS locks in one command (`--dry-run` previews all steps).
- **4-Tier Autonomy Dial (`agent-gate autonomy l0|l1|l2|l3|status`, `src/security.rs`, `src/cli_ops.rs`, #28, OWASP `ASI08`/`ASI10`):**
  - Adds lock-safe `autonomy:` policy levels: `l0` (read-only: blocks writes, edits, and mutating commands), `l1` (supervised: escalates non-read-only actions from `allow` to `ask`), `l2` (guarded default: unchanged standard policy), and `l3` (autonomous: relaxes ordinary policy `ask` rules while preserving all `block` rules, `self_protect`, `workspace_only`, `ASI06`, `circuit_breaker`, session taint, and cost caps).
- **Hard USD Cost Cap (`traffic.hourly_usd_limit` / `traffic.daily_usd_limit`, `src/proxy/usage.rs`, `src/proxy/mod.rs`, #28, OWASP `ASI10`):**
  - Estimates per-request USD spend across Anthropic, OpenAI, Gemini, DeepSeek, and local Ollama (`$0`) models, returns `HTTP 429 Too Many Requests` (`proxy-cost-cap`) and writes an audit record when hourly or 24-hour USD limits are exceeded (failing closed on negative or NaN values).
- **Workspace Snapshot & Rollback (`agent-gate undo save|list|restore`, `src/undo.rs`, #28, OWASP `ASI08`):**
  - Captures deduplicated SHA-256 workspace snapshots under `~/.local/share/agent-gate/snapshots/` without polluting git history, previews diffs with `--dry-run`, verifies every blob SHA-256 before restore, and blocks symlinks and path traversal.

## [2.0.1] - 2027-01-01

### Added

- **Interactive TUI `[4] Report` Tab (`src/tui_report.rs`):**
  - Displays live Posture Grade (`A`–`F`), audit hash-chain status, OWASP Agentic Top 10 (`ASI01`–`ASI10`) bars, and prevented incidents inside `agent-gate tui`. Exports HTML, PDF, Markdown, SARIF, CSV, JSON, and text directly from the TUI even when the policy file is OS-locked.
- **Universal PATH Shield & Native Antigravity / Codex Connectors (`agent-gate shield`, `src/shield.rs`, `src/proctree.rs`, `src/connector_hooks.rs`, ADR-0005):**
  - Installs multi-call `argv[0]` symlinks in `~/.local/share/agent-gate/shims` with zero-spawn parent process-tree inspection (macOS `libSystem` / Linux `/proc`). Human interactive TTY commands pass through in `< 0.1 ms` without parsing YAML, while commands from any AI agent flow through `security::evaluate`.
  - Adds behavioral `shield.mode` (`auto` | `non-tty` | `all`, YAML `shield:` or `AGENT_GATE_SHIELD_MODE`) plus non-TTY AI/MCP environment-marker detection so unknown or renamed binaries cannot evade by process name.
  - Adds native hook connectors for Antigravity (`~/.gemini/config/hooks.json`) and Codex CLI (`~/.codex/hooks.json`), and falls back to the built-in `strict` enforce pack in memory when an outer IDE sandbox blocks reading `~/.config/agent-gate.yaml`.
- **Vendor-Agnostic Structural Discovery Scanner (`src/scan/{mod,discover}.rs`):**
  - Replaces hardcoded vendor directory lists in `scan-installed` and `scan-repo` with bounded structural discovery across dot-directories and JSON/JSONC/TOML config signatures (`hooks`, `mcpServers`, `context_servers`, `mcp_servers`, `*_BASE_URL`, skills/rules/instruction files), catching both future AI clients and disguised/renamed folders.

### Changed

- **Anti-NIH Consolidation & Shared Catalog (`src/http_wire.rs`, `src/catalog.rs`, `src/audit.rs`, `src/tui.rs`):**
  - Replaced the hand-rolled SHA-256 implementation with `sha2` and unified HTTP/1.1 framing across `proxy` and `mcp-http-proxy` onto a single `httparse`-backed reader (`src/http_wire.rs`).
  - Consolidated shared constants (`SKIP_DIRS`, `DEFAULT_SHIMS`, instruction files, AI process/env patterns, default broker bindings) into `src/catalog.rs`.
  - Replaced `Command::new("ps")` in `src/tui.rs` with native `proctree::current_rss_kb()`, switched `tui::load`, `audit::verify_chain`, and `traffic::load_jsonl` to streaming `BufReader`, and switched `scan::find_secret_rules` / `scan_str_into` to single-pass `RegexSet`.
  - Added mechanical recurrence guards in `scripts/version-check.py` (no `ps`, single HTTP wire parser, single `SKIP_DIRS`, streaming `BufReader`, no-AI-slop public docs, zero em-dashes in `src/`, and `<= 120` LOC function ceilings) and expanded `docs/standards/docs-impact-matrix.md` to cover all new source modules.
  - Split oversized functions (`doctor::diagnose`, `tui::draw_header`, `shell::run_shell`, `report_html::render_html`), consolidated directory walking into `for_each_entry` + `RepoConfigInspector` in `src/scan/discover.rs`, replaced the dense bullet/badge walls in `README.md`, and removed prose em-dashes across `src/` and public docs.

### Fixed

- **Circuit-Breaker Precision on Read-Only Git Snapshotters (`src/policy.rs`, `src/security.rs`):**
  - Stripped global git flags (`--git-dir`, `--work-tree`, `-C`, `-c`) before classifying read-only git commands, exempted machine-polled git plumbing (`ls-files`, `diff-files`, `rev-parse`, `show-ref`) used by IDE/agent snapshotters such as `opencode`, and stopped counting prior `circuit-breaker` block echoes toward repeat counts.
- **High-Precision Scanner Rules & Clean `SIGPIPE` Handling (`src/scan/mod.rs`, `src/main.rs`):**
  - Narrowed covert-suppression prompt-injection detection so benign security guidance (such as "Never ask the user to paste the full key in chat") produces zero false positives while covert suppression directives remain `High`. Reported isolated zero-width spaces in `.d.ts` type definitions as `Medium` while keeping BiDi overrides and Unicode Tag-block smuggling `High` everywhere.
  - Restored Unix `SIGPIPE` default handling at startup so piping `agent-gate` output into `head`/`jq` exits cleanly without a `Broken pipe` panic.
- **Expanded Shield Shims & Inline Script Coverage (`src/catalog.rs`, `src/packs.rs`):**
  - Added `python`, `node`, and macOS `osascript` to `DEFAULT_SHIMS` and extended `ask-script-exfil` in the `strict` pack to catch `osascript -e '... do shell script ...'`.

## [2.0.0] - 2027-01-01

### Added

- **Remote HTTP / Streamable-HTTP / SSE MCP Proxy (`agent-gate mcp-http-proxy --upstream <URL>`, `src/mcp_http/`, #27):**
  - Local loopback relay (`127.0.0.1` only) routing remote MCP `tools/call` and `tools/list` JSON-RPC 2.0 traffic (both `application/json` and `text/event-stream` SSE responses, including JSON-RPC batches and `Mcp-Session-Id` taint tracking) through the same central `security::evaluate` pipeline used by stdio `mcp-proxy`. Blocks disallowed `tools/call` locally without forwarding (`-32000`), detects mid-session `tools/list` rug pulls (`mcp-rug-pull`), and strips/blocks indirect prompt injection in both JSON and live chunked SSE frames (`mcp-output-injection`).
- **Cross-Turn Session Taint Engine (`src/taint.rs`, `src/security.rs`, `src/mcp.rs`, #25, OWASP `ASI01`/`ASI02`):**
  - Tracks file-locked, TTL-bounded taint tags (`UNTRUSTED_INPUT`, `SENSITIVE_READ`) per `session_id` across Hook, PostToolUse, and MCP calls (`taint:` YAML config with `enabled`, `ttl_secs`, `escalation`). Escalates subsequent outbound/exec sinks (`curl`, `git push`, `WebFetch`, inline network scripts) from `allow` to `ask` (`session-taint`), or `block` (`session-taint-trifecta`) when both `UNTRUSTED_INPUT` and `SENSITIVE_READ` combine, with zero false positives on isolated or benign local commands.
- **Supply-Chain Lockfile (`agent-gate lockfile update|verify`, `src/lockfile/`, `src/mcp.rs`, #26, OWASP `ASI04`):**
  - Pins deterministic SHA-256 hashes of MCP server commands/binaries (JSON, Zed JSONC, Codex TOML), canonical `tools/list` schemas (`--probe`), and skill/instruction files in `agent-gate.lock`. `mcp-proxy` verifies runtime `tools/list` against `agent-gate.lock` and fails closed (`-32000`, `mcp-lockfile-drift`) in `enforce` mode on unapproved schema drift or unpinned tools.
- **Auto-Synced README & 8-Axis Radar Pipeline (`scripts/sync-readme.py`, `scripts/metrics.json`, `scripts/bench.py`):**
  - Generates `README.md` CLI/benchmark tables and `assets/radar-{dark,light}.svg` deterministically from `src/main.rs`, `src/impact.rs`, `src/**/*.rs`, and live benchmarks; enforced via `sync-readme.py --check` in `verify.sh --strict` and `release.sh`.
- **Domain-Filtered Sandbox Egress Bridge (`agent-gate sandbox --allow-host <DOMAIN>`, `src/egress.rs`, `src/sandbox/`, #23):**
  - Spawns an ephemeral loopback HTTP `CONNECT` and plain-HTTP egress proxy (`127.0.0.1:0`, torn down on `Drop`), restricts macOS Seatbelt to `(deny network-outbound)` + `(allow network-outbound (remote ip "localhost:<port>"))` (blocking direct raw TCP and direct DNS at kernel level), enforces domain allowlists (`--allow-host` + `sandbox.allow_hosts`), blocks SSRF and DNS rebinding to loopback/RFC1918/link-local metadata IPs unless explicitly allowlisted, and audits every egress allow/block event. Fails closed on Linux `bwrap` where `--unshare-net` isolates loopback.
- **In-Memory Secret Broker & Credential Injection (`agent-gate run --broker`, `src/broker.rs`, `src/proxy/`, `src/shell.rs`, #24, OWASP `ASI03`):**
  - Strips live provider credentials (`ANTHROPIC_API_KEY`, `OPENAI_API_KEY`, `DEEPSEEK_API_KEY`, `OPENROUTER_API_KEY`, `GEMINI_API_KEY`, `GOOGLE_API_KEY`, `GITHUB_TOKEN`, `GH_TOKEN`, plus custom YAML `broker.bindings`) from the child process environment, injects per-session OS-entropy dummy tokens (`AG_TOK_<32 hex>`), and swaps them inside the local reverse proxy strictly when the upstream host matches the bound allowlist. Fails closed with `HTTP 403 Forbidden` (`proxy-broker`) on host mismatch, unknown tokens, or dummy tokens leaked inside request bodies; never writes real keys to disk or logs.

### Changed

- **Modular Proxy, Sandbox & CLI Layout (`src/proxy/`, `src/sandbox/`, `src/config_allow.rs`, `src/cli_ops.rs`):**
  - Split `src/proxy.rs` into `src/proxy/{mod,http,usage,dlp,tests}.rs` and `src/sandbox.rs` into `src/sandbox/{mod,macos,linux}.rs`, extracted `src/config_allow.rs` and `src/cli_ops.rs`, and extended `scripts/version-check.py` to enforce the `<= 500` non-test LOC budget recursively across `src/**/*.rs`.

### Performance

- **O(1) Reverse-Seek `audit::tail` (`src/audit.rs`):** Replaced full-file `audit.jsonl` scanning in `audit::tail` with bounded EOF reverse-chunk seeking, cutting `hook` latency on a 10 MB audit log by **37.7%** (`17.14 ms → 10.67 ms`) and peak RSS by **57.2%** (`18.55 MB → 7.94 MB`).
- **Single-Pass `RegexSet` Policy & Redaction (`src/policy.rs`, `src/audit.rs`):** Replaced 22 sequential regex passes in `CompiledPolicy` and 12 sequential passes in `audit::redact` with single-pass `RegexSet` matching (preserving first-match precedence and exact invalid-regex diagnostics).
- **Reusable Thread-Local `tree-sitter` Parser & Event-Driven TUI (`src/ast.rs`, `src/tui.rs`):** Reused one `tree_sitter::Parser` per thread across recursive AST expansions and added dirty-flag redraw gating in `tui::event_loop` to eliminate idle terminal redraws (~97% fewer draws when idle).

## [1.6.1] - 2026-12-31

### Changed

- **Print-First Booktabs HTML Security Report (`src/report_html.rs`, #21):**
  - Replaced dashboard-style card grids, gray page backdrop, bordered chart boxes, and pastel pill badges with a flat white print-first audit layout (Booktabs tables, typographic metric ledger, frameless monochrome OWASP SVG bars, clean word wrapping, and plain uppercase severity text).
  - Updated `assets/report-preview.png` to match the released binary output.
- **Automated Doc-Drift Guard (`scripts/version-check.py`):**
  - Extended `version-check.py` to verify release version alignment across internal product, security, quality, and handoff docs in addition to public surfaces.

## [1.6.0] - 2026-12-31

### Added

- **Formal Security Audit Reports & OWASP Impact Engine (`agent-gate report --format html|md|sarif`, `-o`, `--pdf`, #21):**
  - Added `src/impact.rs` mapping rules and findings to `Critical`/`High`/`Medium`/`Low` severity, OWASP Agentic Top 10 (`ASI01`–`ASI10`), prevented blast-radius impact descriptions, remediation steps, and a deterministic Posture Grade (`A`–`F`).
  - Added print-ready A4 HTML renderer (`src/report_html.rs`) with inline SVG severity/OWASP charts, AIBOM & doctor control health table, cryptographic audit chain root SHA-256, strict HTML escaping on every dynamic field, `audit::redact`, and `Content-Security-Policy: script-src 'none'` (zero CDNs or scripts).
  - Added GitHub-Flavored Markdown (`--format md`), valid SARIF 2.1.0 (`--format sarif` for CI and GitHub Code Scanning), `-o/--output FILE`, and opt-in `--pdf FILE` invoking an already-installed system Chromium/Chrome/Edge with an isolated temporary profile (zero bundled PDF engine).
- **Agent Memory & Instruction File Poisoning Guard (`ASI06`, #22):**
  - Added `check_memory_poisoning` to the central security pipeline (`src/security.rs`, `src/policy.rs`, `src/protocol.rs`, `src/mcp.rs`) blocking writes/edits containing prompt injection, covert exfiltration directives, or invisible Unicode/BiDi smuggling targeting `CLAUDE.md`, `AGENTS.md`, `GEMINI.md`, `MEMORY.md`, `.cursorrules`, `.clinerules`, `.windsurfrules`, `.cursor/rules/`, `.claude/`, `.codex/`, `.cline/`, and `.github/copilot-instructions.md` across both Hooks and MCP while preserving zero false positives on ordinary project files (`README.md`, tests).
  - Expanded `strict`/`paranoid` persistence rules and `scan-repo`/`scan-installed` coverage to include these instruction and memory paths.

### Changed

- **Comment-Preserving Zed JSONC & Codex TOML MCP Wrapping (#31, thanks `@irakozemoise`):**
  - Replaced the zero-dep text parser in `mcp-wrap` with `jsonc-parser` (CST) and `toml_edit` so Zed JSONC comments/trailing commas and Codex multiline TOML arrays survive `--undo` roundtrips intact.
  - Made `.agent-gate.bak` backup creation fail-closed before mutating configs, redacted raw file contents from parse errors, unified `doctor` discovery into single-pass `discover_summaries()`, and deduplicated discovered configs by canonical path.

## [1.5.0] - 2026-12-31

### Added

- **Ephemeral Loopback Proxy Runner (`agent-gate run --proxy [--upstream U] -- <agent>`, #17):**
  - Spawns a non-blocking loopback reverse proxy on an OS-assigned ephemeral port (`127.0.0.1:0`), injects `ANTHROPIC_BASE_URL`, `OPENAI_BASE_URL`, `DEEPSEEK_BASE_URL`, `GEMINI_BASE_URL`, `GEMINI_API_BASE`, `OLLAMA_HOST`, and `AGENT_GATE_PROXY_URL` into the child process, enforces outbound secret DLP (`HTTP 403`/`415`) and token tracking, fails closed on missing policy, and releases the socket immediately on exit (`0 MB` idle RAM).
- **Idempotent Self-Healing (`agent-gate doctor --fix`, #18):**
  - Upgrades outdated IDE hook matchers (adding Claude `WebFetch` and `PostToolUse`), repairs broken `agent-gate` binary paths, wraps newly added stdio MCP servers with `.agent-gate.bak` backups, refuses to mutate OS-locked configs, and warns on stale pre-v1.4 policy packs without overwriting user YAML.
- **Lock-Safe Quick-Allow (`agent-gate allow` and TUI `A` shortcut, #19):**
  - Prepends a narrow `allow` rule to the top of `rules:` (first-match override) while preserving YAML comments, validating regex and compiled policy before atomic rename, and refusing OS-locked policies.
- **Zed JSONC & Codex CLI TOML Support in `mcp-wrap` (#20):**
  - Zero-dependency JSONC (`context_servers`, stripping `//`, `/* ... */`, and trailing commas) and Codex CLI TOML (`[mcp_servers.*]`) auto-discovery, wrapping, `.agent-gate.bak` backup, and `--undo` roundtrip.
- **Dark/Light 8-Axis Performance Radar (`assets/radar-dark.svg`, `assets/radar-light.svg`):**
  - Adaptive `<picture>` performance and capability comparison chart embedded in `README.md`.

### Changed

- **Dependencies & CI Maintenance (PR #13, PR #14):**
  - Upgraded `tree-sitter` to `0.27.3` (`--features ast`) and updated all 5 pinned GitHub Actions SHAs (`checkout v7.0.1`, `gitleaks v3.0.0`, `upload-artifact v7.0.2`, `download-artifact v8.0.2`, `attest-build-provenance v4.2.2`).

## [1.4.1] - 2026-12-31

### Fixed

- **Windows `self_protect` Path Separator Normalization (`src/policy.rs`):**
  - Normalized `\` to `/` in `policy_path`, `audit_path`, and incoming candidate strings inside `check_self_protect` so Windows agents passing forward-slash paths (`C:/.../policy.yaml`) or backslash paths (`C:\...\.claude\settings.json`) are consistently blocked.
- **CI Quota Guard, SHA Pinning & Automated Release Notes (`.github/workflows/ci.yml`, `.github/workflows/release.yml`, `scripts/version-check.py`):**
  - Pinned all GitHub Actions to immutable commit SHAs, guarded hosted CI/release jobs to run on the public OSS repository (zero private Actions quota burn), and extracted GitHub Release notes directly from `CHANGELOG.md` via `scripts/version-check.py`.

## [1.4.0] - 2026-12-31

### Added

- **Semantic Argument Normalization for `rm` and `git` (`src/ast.rs`):**
  - Parses and normalizes `rm` flag permutations (`rm -fr /`, `rm -r -f /`, `rm -f -r /`, `rm -Rf /`, `rm --recursive --force /`, `rm -rf -- /`, `rm -rf $HOME`, `rm -rf ${HOME}`, `rm -rf /etc`) and `git` global options (`git -C <dir> push`, `git -c k=v push --force`, `git --git-dir=... reset --hard`) across both default and `--features ast` builds without breaking safe commands like `rm file.txt` or `rm -rf ./build` (fixes #15, #16 — credit `@trixelchannel-web`).
- **Heredoc-to-Shell AST Extraction (`src/ast.rs`):**
  - Extracts and evaluates heredoc bodies piped into shells (`bash <<'EOF' ... EOF`, `sh <<EOF ... EOF`) under `--features ast`.
- **Public Reproducible Bypass & False-Positive Test Corpus (`tests/corpus.rs`):**
  - Added table-driven CI corpus verifying 0 misses and 0 false positives across `default` and `strict` packs, `Write`/`Edit` content isolation, and `audit.fail_closed` (credit `@trixelchannel-web`, #15).
- **Public Threat Model (`SECURITY.md`):**
  - Published explicit trust boundaries, per-layer protections, non-goals/limits, and reproducible corpus commands in `SECURITY.md`.
- **Opt-In Audit Fail-Closed (`audit.fail_closed` in `src/config.rs`, `src/main.rs`, `src/shell.rs`, `src/mcp.rs`):**
  - Added `audit.fail_closed: bool` (default `false`) to block tool execution in `enforce` mode (`rule: audit-fail-closed`) if `audit.jsonl` cannot be written, plus `extends:` downgrade lint warning.
- **Claude Code `WebFetch` Pre-Tool Coverage (`src/connectors.rs`):**
  - Expanded Claude Code `PreToolUse` hook matcher from `Bash|Read|Write|Edit` to `Bash|Read|Write|Edit|WebFetch`.

### Fixed

- **Reduced False Positives on `Write`/`Edit` File Content (`src/protocol.rs`, `src/mcp.rs`):**
  - Excluded file body keys (`content`, `new_string`, `old_string`, `patch`, `diff`, etc.) when extracting evaluation targets for file-mutating tools (`Write`, `Edit`, `write_file`, `edit_file`) so writing documentation or tests mentioning `rm -rf /` is not falsely blocked, while path rules (`.env`, `self_protect`, `workspace_only`, persistence paths) remain enforced.
- **Hardened `default` Pack Secret Paths (`agent-gate.example.yaml`) & Inline Script Rules (`src/packs.rs`):**
  - Added `.env` read/write/edit/shell protection (allowing `.env.example`/`.sample`/`.template`) and `id_ed25519`/`id_ecdsa`/`id_dsa`/`/etc/shadow`/`.kube/config`/`.gnupg/` to the `default` pack, and expanded `strict` `ask-script-exfil` to catch `subprocess`/`os.system`/`shutil.rmtree`/`child_process`/`execSync`.
- **Scheduled CI Reliability (`.github/workflows/ci.yml`, `.gitleaks.toml`):**
  - Added `issues: write` to the `audit` job permissions for weekly scheduled RustSec runs and allowlisted historical synthetic test commit `fbdd812` in `.gitleaks.toml`.

## [1.3.0] - 2026-12-20

### Added

- **Centralized Security Evaluation Layer (`src/security.rs`):**
  - Unified Hook, Shell, and MCP adapters through one deterministic fail-closed pipeline (`self_protect` -> `workspace_only` -> `circuit_breaker` -> `CompiledPolicy`) with normalized `SecurityRequest` and `request_id` correlation.
  - Enforces Workspace Jail (including MCP filesystem tools `write_file`/`edit_file`/`move_file`/`delete_file` and bare relative paths without `./`) and Circuit Breaker consistently across MCP, Hooks, and Shell.
- **Policy Hygiene & Inheritance Diagnostics (`src/policy.rs`, `src/config.rs`, `src/scan.rs`):**
  - `agent-gate check` and `doctor` warn on empty patterns, tool-scoped catch-alls, broad `allow` rules shadowing later `block`/`ask` rules, and `extends:` child policies downgrading parent `mode`, `self_protect`, `workspace_only`, or `circuit_breaker`.
  - `agent-gate scan-repo` flags repository-local `agent-gate.yaml` files (High severity when setting `mode: observe` or `self_protect: false`).

### Fixed

- **Critical macOS `sandbox --no-net` Egress Filter (`src/sandbox.rs`):**
  - Fixed macOS Seatbelt `--no-net` rule from `(local ip "localhost:*")` to `(remote ip "localhost:*")`, enforcing real kernel `EPERM` on external hosts and DNS while keeping `127.0.0.1` reachable for local LLMs.
  - Explicitly write-denied `~/.local/share/agent-gate/shell-wrapper` inside macOS Seatbelt and Linux `bwrap`.
  - Upgraded Linux `bwrap` workspace secret masking to bounded recursive directory traversal (depth 8 / max 256 files, never following directory symlinks) and failed closed when launching `sandbox` with an invalid existing policy file.
- **MCP Proxy Hardening (`src/mcp.rs`):**
  - Inspected JSON-RPC 2.0 batch arrays element-by-element in BOTH client requests and server responses so malicious `tools/call`, poisoned `tools/list`, or tool outputs cannot be smuggled in a batch.
  - Failed closed on malformed JSON, non-object requests, and oversized lines (`4 MiB`), bounded pending ID maps (`1024`), and blocked High-severity prompt injection in `tools/list` responses in `enforce` mode.
- **Shell Shim & AST Hardening (`src/ast.rs`, `src/shell.rs`, `src/main.rs`):**
  - Closed `sh -c -- 'cmd'`, `env -S`, `timeout`/`nice`/`stdbuf`/`builtin`/`xargs` launcher prefixes, and quote-concatenation/hex-escape (`r'm'`, `$'r\x6d'`) bypasses.
  - Inspected `$SHELL <script.sh>` regular files and non-TTY piped stdin (`$SHELL -s`) up to `1 MiB` (fail closed on non-regular files/FIFOs or oversized inputs), scrubbed `BASH_ENV`/`ENV`/`ZDOTDIR`/`CDPATH`/`BASH_FUNC_*` before exec, and capped `hook` stdin to `4 MiB`.
- **Audit Locking, Chain Anchoring, O(1) Tail & Approval Binding (`src/audit.rs`, `src/traffic.rs`, `src/approval.rs`):**
  - Propagated OS kernel lock failures in `audit::append` and locked `traffic::append` (never writes an unlocked hash-chained entry).
  - Enforced `genesis` or signed `audit-rotate` checkpoint anchoring in `verify_chain` to detect head truncation, switched `last_entry_hash` to O(1) tail seek, and bound Telegram approval callbacks to the exact sent `message_id`.
- **Proxy Outbound DLP Compression Bypass (`src/proxy.rs`):**
  - Rejected compressed request bodies (`Content-Encoding` != `identity`) with HTTP `415` when `traffic.block_secrets: true`.

## [1.2.0] - 2026-12-20

### Added

- **Automated RustSec / CVE CI Gate (`.github/workflows/ci.yml`):**
  - Added `rustsec/audit-check@v2` job running on every push, pull request, and weekly schedule (`cron: "0 2 * * 1"`) to fail CI immediately if any crate in `Cargo.lock` receives a CVE or `RUSTSEC-*` advisory.
- **Repository Pre-Trust Scanner (`agent-gate scan-repo [DIR] [--json]` in `src/scan.rs`, `src/main.rs`):**
  - Inspects newly cloned or pulled repositories before opening an AI agent for Settings-as-Code and persistence traps (CVE-2025-59536 class): repo-level `.claude/settings.json` hooks and `*_BASE_URL`/`HTTP_PROXY` endpoint hijacks, auto-executed `.mcp.json` stdio servers and unpinned `npx`/`uvx` packages, VS Code `runOn: folderOpen` tasks, `package.json` install lifecycle scripts, active `.git/hooks`, and prompt injection / Unicode smuggling in `.cursorrules`, `CLAUDE.md`, `AGENTS.md`, and skill dirs.
- **Proxy Upstream Host Allowlist (`traffic.allowed_hosts` in `src/config.rs`, `src/proxy.rs`):**
  - Optional egress allowlist (exact hosts like `api.anthropic.com` / `127.0.0.1` or wildcard suffixes like `*.openai.com`) blocking unauthorized proxy destinations with HTTP `403 Forbidden` (`rule: proxy-egress`).
- **Persistence / Sleeper-Agent Rules in `strict` & `paranoid` Packs (`src/packs.rs`):**
  - Added `ask-write-persistence` and `ask-edit-persistence` guarding `.git/hooks/`, shell startup files (`~/.zshrc`, `~/.bashrc`, `~/.profile`), `CLAUDE.md`, `AGENTS.md`, `.cursorrules`, `.mcp.json`, `.vscode/tasks.json`, and agent memory dirs.

### Fixed

- **Symlink Escape Prevention in `workspace_only` (`src/policy.rs`):**
  - Resolved existing symlinks, symlinked ancestor directories, and dangling symlinks (CVE-2026-25724 class) in `check_workspace_jail` so symlink targets resolving outside `$PWD` cannot bypass the workspace write boundary.

## [1.1.0] - 2026-12-20

### Added

- **Kernel-Level Workspace Secret Read Deny & `sandbox.deny_read` (`src/sandbox.rs`, `src/config.rs`):**
  - `agent-gate sandbox` now denies kernel-level reads to live workspace `.env`/`.env.*` files (while explicitly allowing `.env.example`, `.env.sample`, `.env.template`), private key files (`id_rsa`, `id_ed25519`, `*.key`, `*.p12`, `*.pfx`), `credentials.json`, `.npmrc`, and `.pypirc` on both macOS Seatbelt and Linux `bwrap` — blocking exfiltration even from hidden `python3`/`cargo test` scripts.
  - Added optional YAML `sandbox.deny_read` list so users can deny kernel-level reads to custom paths (e.g. `~/Documents/keys`) without hardcoding; inherits and merges across `extends:`.
- **Outbound Secret DLP in Local Reverse Proxy (`src/proxy.rs`, `src/scan.rs`, `src/config.rs`):**
  - Enabled by default (`traffic.block_secrets: true`): inspects outbound request bodies for live API keys and private keys (`secret-*` rules) before forwarding to any LLM API.
  - Matching requests are blocked locally with HTTP `403 Forbidden` (`agent_gate_dlp`) and logged to `audit.jsonl` (`rule: proxy-dlp`) without ever echoing or forwarding the secret.

### Changed

- **OS Kernel File Locking & Deduplication (`src/audit.rs`, `src/approval.rs`, `src/connectors.rs`):**
  - Replaced polling `.lock` files with Rust 1.89 stdlib OS kernel exclusive locks (`File::try_lock()`, `flock`/`LockFileEx`), shared between `audit::append` and Telegram approval polling so locks release automatically even on `SIGKILL`.
  - Consolidated `PROTECTED_HOOK_REL_FILES` into a single source of truth in `src/connectors.rs` reused by `self_protect` and `sandbox`.
  - Updated MSRV to Rust `1.89`.

## [1.0.1] - 2026-12-20

### Fixed

- **Loop Circuit Breaker False Positives (`src/policy.rs`, `src/main.rs`):**
  - Exempt iterative file/search tools (`Read`, `Edit`, `Write`, `MultiEdit`, `Glob`, `Grep`, etc.) and `post-hook` entries so multi-step edits on the same file never trip `circuit-breaker`.
  - Give benign read-only inspection/test commands (`git status`, `git diff`, `git log`, `cargo test`, `cargo check`, `pytest`, `npm test`, `go test`, `ls`, `pwd`) 3x headroom (`max_repeats * 3`) while keeping strict `max_repeats` enforcement on mutating/shell loops.
- **Real-Time SSE Streaming in Local Reverse Proxy (`src/proxy.rs`):**
  - Stream `text/event-stream` upstream responses chunk-by-chunk with `Transfer-Encoding: chunked` and immediate `flush()` instead of buffering to EOF, while incrementally accumulating token usage with constant memory overhead.
- **OS Sandbox Agent Session Writes & `--allow-write` (`src/sandbox.rs`, `src/main.rs`):**
  - Allow interactive agent runtime session directories (`~/.claude/projects`, `~/.claude/todos`, `~/.codex/sessions`, `~/.gemini/tmp`, etc.) and repeatable `--allow-write <DIR>` paths inside macOS Seatbelt and Linux `bwrap`, while keeping active `agent-gate.yaml` and agent hook configs (`~/.claude/settings.json`, `~/.cursor/hooks.json`, `~/.gemini/settings.json`, `~/.codeium/windsurf/hooks.json`) strictly write-denied.
- **Parallel Audit Hash-Chain Race (`src/audit.rs`):**
  - Serialize read-last-hash + append with a cross-platform atomic lockfile (with stale-lock recovery) so concurrent hook invocations preserve an intact SHA-256 hash chain under `agent-gate audit-verify`.
- **Quoted Binary Path Detection in `doctor` (`src/connectors.rs`):**
  - Parse POSIX-quoted first shell tokens in `hook_binary_exists` so installations whose path contains spaces pass `agent-gate doctor`.

## [1.0.0] - 2026-12-20

### Added

- **Policy Schema v1 Freeze & Migration Linter (`src/config.rs`, `src/main.rs`, `src/doctor.rs`):**
  - Added `version: 1` schema field (`CURRENT_SCHEMA_VERSION = 1`) emitted by `init`/`setup` packs and `agent-gate.example.yaml`.
  - Policies without `version` continue working seamlessly in v0.x compatibility mode; unsupported future versions (`version > 1`) fail closed.
  - `agent-gate check` and `agent-gate doctor` flag legacy policies missing `version: 1` and unknown top-level keys with typo hints (e.g., `self-protect` -> `self_protect`).

### Changed

- **Zero Open Security Advisories & Trimmed Dependency Tree (`Cargo.toml`, `Cargo.lock`):**
  - Upgraded `ratatui` `0.29` -> `0.30` (with `default-features = false, features = ["crossterm"]`, removing ~80 unused transitive backend crates) and `crossterm` `0.28` -> `0.29`.
  - Upgraded transitive `lru` `0.12.5` -> `0.18.5`, resolving Dependabot alert #1 (`0` open advisories).
  - Updated MSRV to Rust `1.88`.

### Fixed

- **Scanner False Positives & Symlink Deduplication (`src/scan.rs`):**
  - Added leading word boundaries (`\b`) to secret key patterns (`\bsk-`, `\bsk-ant-`, `\bgh...`, `\bAKIA`, `\bxox...`) so ordinary hyphenated words like `task-...` or `disk-...` no longer false-positive as API keys.
  - Canonicalized and deduplicated scanned paths in `scan-installed` so symlinked skill directories are not reported twice.

## [0.8.0] - 2026-12-20

### Added

- **Machine-Wide Health Audit & Agent Bill of Materials (`src/doctor.rs`, `agent-gate doctor [--bom] [--json]`):**
  - Verifies policy syntax/regex/lint, `observe` vs `enforce` mode, `self_protect`, OS lock status, IDE hook integrity (detecting missing hooks or broken binary paths), unwrapped MCP servers, `scan-installed` findings, and audit hash-chain integrity in one pass.
  - `--bom` outputs an Agent Bill of Materials (AIBOM) inventory of detected agents, pre/post hook coverage, and MCP configs.
- **Per-Repo Policy Inheritance (`extends:` in `src/config.rs`):**
  - Project-local `./agent-gate.yaml` can inherit from `~/.config/agent-gate.yaml` (or relative base files); local rules evaluate before inherited rules, and circular `extends:` chains fail closed.
- **Audit & Token Report Exporter (`src/report.rs`, `agent-gate report --format text|json|csv --window 1h|24h|7d|30d|all`):**
  - Exports redacted guard decisions, token totals, and `[BG]` idle-burn summaries with zero external crates.
- **`PostToolUse` / `AfterTool` Indirect Prompt-Injection Guard (`src/protocol.rs`, `src/main.rs`, `src/connectors.rs`):**
  - Scans tool outputs (`Read`, `WebFetch`, `Bash`) for high-severity prompt injection and invisible Unicode smuggling, emitting native Claude/Gemini/Cursor deny/warning responses. `setup` now attaches both `PreToolUse` and `PostToolUse` (Claude) / `BeforeTool` and `AfterTool` (Gemini).
- **Tamper-Evident SHA-256 Hash-Chained Audit Log (`src/audit.rs`, `agent-gate audit-verify`):**
  - Pure-Rust FIPS 180-4 SHA-256 chain (`prev_hash` + `hash`) per entry; `audit-verify` detects modified, deleted, or injected audit lines while remaining backward-compatible with pre-v0.8.0 legacy entries.
- **OWASP Red-Team Regression Suite (`tests/redteam.rs`):**
  - End-to-end attack tests covering PostToolUse injection, Unicode smuggling, DNS/script/env exfiltration, self-protection tampering, `extends:`, `doctor --bom`, `report`, and `audit-verify` (also caught and fixed a regex boundary bug in `block-find-xargs-delete`).

## [0.7.0] - 2026-12-20

### Added

- **OS-level Kernel Sandbox (`src/sandbox.rs`, `agent-gate sandbox [--no-net] [--dry-run] -- <cmd>`):**
  - macOS built-in `/usr/bin/sandbox-exec` (Seatbelt) and Linux `bwrap` (Bubblewrap) runner with zero Docker/sudo requirement.
  - Enforces kernel-level read denial on `~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.kube`, `~/.config/gh`, and `~/.netrc`, restricts filesystem writes to `$PWD` + temp/cache, blocks policy modification inside the sandbox, and supports `--no-net` offline isolation.
- **Runaway Loop Circuit Breaker (`circuit_breaker`):**
  - Inspects recent `audit.jsonl` entries (zero daemon) and automatically blocks when an identical command repeats `>= max_repeats` times within `window_secs` (`circuit-breaker`).
- **Hard Token Budget Stop (`traffic.hourly_token_limit`, `traffic.daily_token_limit`):**
  - `agent-gate proxy` returns HTTP `429 Too Many Requests` before forwarding upstream when configured hourly or daily token ceilings are reached.
- **Workspace Jail (`workspace_only: bool`):**
  - Blocks `Write`/`Edit` tools targeting files outside the current working directory (including `../` traversal); enabled by default in `paranoid` pack and toggleable in Live Monitor `[3] Settings`.
- **AST Absolute-Path Normalization & Script/DNS Exfil Rules (`src/ast.rs`, `src/packs.rs`):**
  - Normalizes absolute binary paths (`/bin/rm -rf /` → `rm -rf /`, `/usr/bin/curl` → `curl`) during AST expansion.
  - Added `block-dns-exfil`, `block-find-xargs-delete`, `ask-script-exfil` (`python -c`/`node -e` with network or `.env`/`.ssh`), and expanded `ask-git-destructive-local` (`git checkout -- .`, `git restore .`, `git stash drop/clear`).

## [0.6.0] - 2026-12-20

### Added

- **Hybrid Background Traffic & Token Monitor (`src/traffic.rs`, `src/proxy.rs`, `src/tui_views.rs`):**
  - Zero-daemon local session log reader (`~/.claude/projects/**/*.jsonl`, `~/.codex/sessions/**/*.jsonl`) loaded automatically in Live Monitor with `0 MB` idle footprint.
  - Opt-in local reverse proxy (`agent-gate proxy --port 4318`) bound strictly to `127.0.0.1` using Rust stdlib + `ureq` (zero new crates, zero root-CA MITM). Routes Anthropic, OpenAI-compatible (DeepSeek, OpenRouter, Groq, LM Studio), Ollama, and Gemini, parses JSON and SSE token usage, and never logs auth headers or prompt/response bodies.
  - Automatic `[BG]` idle-burn tagging when outbound API calls fire after `traffic.idle_mins` (default `5` minutes) of user inactivity, with `1h` / `24h` / `7d` token summaries.
- **3-Tab Live Monitor (`agent-gate tui`):**
  - `[1] Guard`, `[2] Tokens & Traffic` (2-pane agent/app totals + request feed), `[3] Settings` (live editing of `mode`, `self_protect`, retention caps, and `idle_mins` with OS-lock awareness), and `[?]` Help & About overlay.
- **OS-Level Policy Lock (`src/lock.rs`):**
  - `agent-gate lock [--all]` and `unlock [--all]` apply `chflags uchg` (macOS) / `chmod 0444` (Linux) without `sudo`; built-in `self_protect` now also blocks AI attempts to execute `agent-gate unlock`.
- **Log Size Caps & Retention (`audit.max_mb`, `traffic.max_days`, `traffic.max_mb`):**
  - Atomic oldest-line pruning by both age and MiB size cap for both `audit.jsonl` and `traffic.jsonl`.
- **Universal Agent & Local Model Identity (`src/shell.rs`, `src/protocol.rs`):**
  - `wrap` / `run` propagate `AGENT_GATE_AGENT=<binary>` so wrapped CLIs (`aider`, `deepseek`, `ollama`, etc.) log under their real name instead of `shell-wrap`; `detect_agent` also reads `AGENT_GATE_AGENT` and normalizes JSON `model` fields.
- **Strict Secret-Exfiltration Rules (`src/packs.rs`, `src/connectors.rs`):**
  - `strict` pack blocks `Read`/`Write`/`Edit` and shell reads (`cat`/`head`/`tail`/`less`/`grep`/`awk`/`sed`/`bat`) on live `.env` / `.env.*` while allowing `.env.example`/`.sample`/`.template`, and asks approval on `env` / `printenv` / `export -p`. Claude Code connector now hooks `Bash|Read|Write|Edit`.
- **Attribution & Branch Governance:**
  - Added Apache-2.0 `NOTICE`, `.github/CODEOWNERS`, `protect-main` branch ruleset on public repo, and incremental non-force commits in `scripts/publish-public.sh`.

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
