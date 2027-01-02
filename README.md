<div align="center">
  <img src="./assets/banner.jpg" alt="agent-gate" width="100%" />
  <br /><br />
  <p>
    <a href="https://github.com/UnknownDevBUG/agent-gate/stargazers"><img src="https://img.shields.io/github/stars/UnknownDevBUG/agent-gate?style=flat&logo=github&label=" alt="Stars" /></a>
    <a href="https://github.com/UnknownDevBUG/agent-gate/releases"><img src="https://img.shields.io/github/downloads/UnknownDevBUG/agent-gate/total?style=flat&label=downloads&color=4c1" alt="Downloads" /></a>
    <a href="https://github.com/UnknownDevBUG/agent-gate/releases/latest"><img src="https://img.shields.io/github/v/release/UnknownDevBUG/agent-gate?style=flat&label=release" alt="Release" /></a>
    <a href="https://github.com/UnknownDevBUG/agent-gate/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/UnknownDevBUG/agent-gate/ci.yml?branch=main&style=flat&label=CI" alt="CI" /></a>
    <a href="https://github.com/UnknownDevBUG/agent-gate/blob/main/LICENSE"><img src="https://img.shields.io/github/license/UnknownDevBUG/agent-gate?style=flat&label=license" alt="License" /></a>
    <img src="https://img.shields.io/badge/macOS_%7C_Linux_%7C_Windows-4f8ff7?style=flat" alt="macOS | Linux | Windows" />
  </p>
</div>

## What it does

AI coding agents run shell commands, edit files, and call MCP tools with your local permissions.
`agent-gate` sits in front of those tool calls as a single Rust binary, evaluates every action
through one central policy engine, and returns `allow`, `ask`, or `block`.

It runs once per tool call and exits. No background daemon, no open port, no database.

<div align="center">
  <img src="./assets/demo.gif" alt="agent-gate v2.3.0 live enforcement demo" width="100%" />
</div>

*Live walkthrough: semantic flag normalization, Write content isolation (0 false positives), OS kernel egress bridge (`--allow-host`), in-memory Secret Broker (`--broker`), `agent-gate.lock` + SHA-256 audit verification, and formal HTML/OWASP report export.*

## Supported Agents

Works with **any CLI agent or local model**. Built-in native hooks cover **Claude Code**, **Cursor**, **Gemini CLI**, **Antigravity**, **Codex CLI**, and **Windsurf**; `agent-gate shield enable` intercepts every other CLI or local model (`Aider`, `Cline`, `OpenCode`, `Continue`, `Ollama`, `LM Studio`, `DeepSeek`, `Qwen`, custom agents) via `PATH` shims, alongside universal MCP wrapping (`JSON` / Zed `JSONC` / Codex `TOML`) and `agent-gate sandbox`.

## How it works

<div align="center">
  <img src="./assets/explainers/how-it-works.jpg" alt="How agent-gate stops destructive AI tool calls before execution" width="92%" />
</div>

```text
  agent (Hook / MCP stdio & HTTP-SSE / Shell shim / OS Sandbox --allow-host / Proxy --broker)
      │
      │  tool call + paths + session_id
      ▼
  central evaluator ──► self-protect → workspace jail → memory guard (ASI06)
                     ──► circuit breaker → YAML rules → session taint (ASI01/02)
                              │
                              ├─ allow → exit 0 (or forward / swap brokered key on bound host)
                              ├─ ask   → native prompt, live TUI (`y`/`t`/`n`), desktop dialog, or Telegram
                              └─ block → exit 2 / native deny / JSON-RPC -32000 / HTTP 403
      │
      ├──► agent-gate.lock (pinned MCP schemas & skills, ASI04 runtime drift block)
      ├──► ~/.local/share/agent-gate/audit.jsonl (SHA-256 hash chain + flock)
      └──► optional webhook alert (generic / Slack / Discord)
```

| Control | What it does |
| --- | --- |
| **Normalizer + AST (`--features ast`)** | Normalizes `rm` and `git` flag permutations in every build; `tree-sitter-bash` unpacks pipes, `$(...)`, `sudo`/`env`, `eval`, and heredocs. |
| **Universal PATH Shield (`shield`)** | Multi-call `argv[0]` shims with zero-spawn parent process-tree checks (`< 0.1 ms`). Human TTY commands `exec()` straight through; AI callers and `non-tty` modes pass through the evaluator. |
| **Memory & Skill Guard (`ASI06`, `scan`)** | Blocks prompt injection and invisible Unicode smuggling in `Write`/`Edit` to instruction files, and discovers dot-dir agent configs (`JSON`/`JSONC`/`TOML`) by structure instead of vendor names. |
| **Session Taint (`ASI01`/`ASI02`)** | Tracks file-locked TTL taint (`UNTRUSTED_INPUT`, `SENSITIVE_READ`) per `session_id`; escalates sinks to `ask` and blocks the Lethal Trifecta. |
| **Supply-Chain Lockfile (`lockfile`, `ASI04`)** | Pins SHA-256 hashes of MCP servers, `tools/list` schemas, and skills in `agent-gate.lock`; fails closed in `mcp-proxy` on schema drift. |
| **Package Install Guard (`check-pkg`, `supply_chain:`, `ASI04`)** | Catches direct URL/git installs and typosquatting/slopsquatting offline across npm, PyPI, and Cargo; opt-in `supply_chain.verify: true` and `agent-gate check-pkg` verify OSV.dev malware/CVEs and registry age (`< 30d` / 404). |
| **OS Sandbox & Egress (`sandbox`)** | Blocks reads to `~/.ssh`, `~/.aws`, and workspace `.env`/keys in macOS `sandbox-exec`, Linux `bwrap`, or Windows AppContainer + Job Objects; `--allow-host` (macOS) restricts outbound traffic to allowlisted domains and blocks SSRF IPs. |
| **Proxy DLP & Secret Broker (`--broker`, `ASI03`)** | Returns `HTTP 403` on secret leaks and `HTTP 415` on compressed bodies; replaces child API keys with `AG_TOK_*` dummy tokens injected strictly on bound hosts. |
| **Autonomy Dial, USD Cost Cap & Undo (`ASI08`/`ASI10`)** | Four autonomy levels (`l0` read-only to `l3` auto-allow `ask`), hard hourly/daily USD proxy caps (`HTTP 429`), and SHA-256 `agent-gate undo` workspace snapshots and rollback. |
| **Live In-TUI & Desktop Approvals (`tui`, `approval`)** | Pending `ASK` prompts appear live in `agent-gate tui` (`y` Allow Once, `t` Allow 15m, `n` Deny; works over SSH) or pop up a native OS dialog with a 15-minute lease; human terminals auto-unlock and re-lock OS-locked policies in one step. |
| **Audit Reports (`report`)** | Exports print-ready A4 HTML (Booktabs, inline OWASP SVG, `script-src 'none'`), PDF, Markdown, and SARIF 2.1.0 with every dynamic field redacted and escaped. |

## Live Monitor

Run `agent-gate tui` to open the terminal monitor across every connected agent and local model:

- **`[1] Guard`:** live hook/MCP/shell verdicts, action gauges, per-agent/model breakdown, shield status, and process RSS.
- **`[2] Tokens & Traffic`:** 2-pane token and outbound API monitor showing `1h`, `24h`, and `7d` usage across local session logs (zero-daemon) and optional `agent-gate proxy`, with `[BG]` idle-burn and DLP `403`/`415` flags.
- **`[3] Settings`:** view and edit runtime and retention settings (`mode`, `autonomy`, `approval.local`, `self_protect`, `max_days`, `max_mb`, `idle_mins`) directly in `agent-gate.yaml` (auto-unlocks, saves, and re-locks in verified interactive human terminals; stays `[LOCKED]` for non-TTY/AI callers).
- **`[4] Report`:** live Posture Grade (`A`–`F`), OWASP `ASI01`–`ASI10` breakdown, prevented incidents, and one-key export (`e` / `Enter`) to HTML, PDF, Markdown, SARIF, CSV, JSON, or text (works even while `LOCKED`).
- **`[?] About`:** keybinding reference and project attribution overlay.

<div align="center">
  <img src="./assets/tui-monitor.png" alt="agent-gate v2.3.0 Live Monitor: Guard tab" width="100%" />
  <br /><br />
  <img src="./assets/tui-tokens.png" alt="agent-gate v2.3.0 Live Monitor: Tokens & Traffic tab" width="100%" />
</div>

### Formal Security Audit Reports

Generate print-ready A4 HTML, Markdown, SARIF 2.1.0, or PDF audit reports with Posture Grade (`A`–`F`), prevented blast-radius impact mapped to OWASP Agentic Top 10 (`ASI01`–`ASI10`), AIBOM, and cryptographic audit chain root SHA-256:

```sh
agent-gate report --format html --window 7d -o security-report.html
agent-gate report --format sarif --window 24h -o agent-gate.sarif
agent-gate report --pdf security-report.pdf
```

<div align="center">
  <img src="./assets/report-preview.png" alt="agent-gate v2.3.0 Formal A4 HTML Security Audit Report" width="90%" />
</div>

See [USAGE.md](USAGE.md#category-d-monitor-live-events-tokens-and-outbound-secret-dlp) for the numbered `1–4` annotated TUI walkthrough.

Shortcuts: `1`–`4`/`Tab` switch views, `y`/`t`/`n` live approve (`Allow Once` / `15m` / `Deny`) on pending `ASK`, `j`/`k` move (`h`/`l` switch panes in Tokens or format in Report), `f` filter action / report format, `a` filter agent, `A` Quick-Allow selected event, `/` search, `w` time window, `b` `[BG]`-only, `s` save settings, `e`/`Enter` export report, `p` pause/resume, `r` reload, `?` Help & About, `q` quit.

## Resource Usage & Benchmarks

Because `agent-gate` is a single native Rust binary with **no background daemon**, it uses **0 MB RAM and 0 open ports while idle**. Measured on Apple Silicon macOS (`--release --locked --features ast`, `strict` pack with 22 rules, 25 runs via `perf_counter` + `/usr/bin/time -l`):

<!-- BEGIN:BENCH-TABLE -->
| Workload | Median Latency | p95 Latency | Peak RSS | Background / Idle |
| --- | --- | --- | --- | --- |
| `hook` allow (Claude Bash) | `27.2 ms` | `43.6 ms` | `8.6 MB` | Exits immediately (`0 MB` idle) |
| `hook` block (AST `sudo /bin/bash -x -c 'curl \| sh'`) | `27.5 ms` | `35.4 ms` | `8.3 MB` | Exits immediately (`0 MB` idle) |
| `hook` allow (`10 MB` `audit.jsonl`, `circuit_breaker` on) | `26.7 ms` | `27.4 ms` | `8.1 MB` | O(1) reverse-seek `tail` (`0 MB` idle) |
| `hook` block (Unknown agent `auto_extract`) | `26.2 ms` | `30.3 ms` | `8.2 MB` | Exits immediately (`0 MB` idle) |
| `tui` live monitor (500ms refresh) | — | — | `4.6–5.3 MB` | Event-driven redraw (~97% fewer idle draws) |
| **Idle (no active tool call)** | — | — | **`0 MB`** | **`0%` CPU, `0` open ports** |
| **Release binary (`--features ast`)** | — | — | **`4.68 MB`** | Single native binary (`v2.3.0`, `179` tests passing) |
<!-- END:BENCH-TABLE -->

*(The ~10–12 ms wall-clock time includes OS process spawn, YAML parse, single-pass `RegexSet` compilation, AST expansion, and audit write; internal policy evaluation takes `< 1–4 ms`.)*

<div align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="./assets/radar-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="./assets/radar-light.svg" />
    <img src="./assets/radar-dark.svg" alt="agent-gate v1.4.1 vs v2.3.0 8-axis performance and security radar" width="100%" />
  </picture>
</div>

## Install & quick setup

One-line installer for macOS (Apple Silicon/Intel) and Linux (`x86_64`). Downloads the `--features ast` release binary and verifies its SHA-256 checksum:

```sh
curl -LsSf https://raw.githubusercontent.com/UnknownDevBUG/agent-gate/main/install.sh | sh
agent-gate setup --mcp              # hooks Claude/Cursor/Gemini/Antigravity/Codex/Windsurf + wraps MCP configs
agent-gate shield enable            # optional: universal PATH shims catching EVERY AI agent via process tree
agent-gate status                   # inspect hooked agents, Universal Shield, MCP configs, and audit counts
agent-gate mode enforce             # switch from observe to enforce when ready
```

For **any** CLI agent (no hooks or MCP required), or with an **OS Kernel Sandbox** (macOS `sandbox-exec` / Linux `bwrap` / Windows AppContainer):

```sh
eval "$(agent-gate env)" && ag <any-ai-agent>
agent-gate run --proxy -- <any-ai-agent>        # ephemeral loopback DLP + token proxy (closes on exit)
agent-gate run --broker -- <any-ai-agent>       # strip live API keys from child env; inject only on bound hosts
agent-gate sandbox -- <any-ai-agent>            # blocks ~/.ssh, ~/.aws, writes outside $PWD
agent-gate sandbox --no-net -- <any-ai-agent>   # offline mode (localhost only)
agent-gate sandbox --allow-host api.anthropic.com -- <any-ai-agent>  # kernel domain-filtered egress (macOS)
```

Or build from source (Rust 1.89+):

```sh
cargo install --path . --locked --features ast
```

Release binaries ship with `ast` enabled, SHA-256 checksums (`SHA256SUMS.txt`), and GitHub build provenance attestations (`gh attestation verify`). Leaving `--features ast` off keeps tree-sitter and the C toolchain out of the build.

## Quick test

```sh
agent-gate setup --all                         # one-command enforce policy + hooks + MCP + shield + OS lock
agent-gate autonomy l2                         # set autonomy level (l0 read-only .. l3 autonomous)
agent-gate undo save --label pre-ai            # snapshot workspace files before an AI edit
agent-gate doctor --bom                        # audits hooks, MCP, lock, binary shadows, skills, audit chain + AIBOM
agent-gate doctor --fix                        # upgrades outdated hooks & wraps new stdio MCP servers (lock-safe)
agent-gate scan-repo .                         # checks a repo for pre-trust hooks, rogue MCP & traps
agent-gate eval "rm --recursive --force \$HOME" # dry-run a command (exit 2)
agent-gate audit-verify                        # verifies SHA-256 tamper-evident audit hash chain
agent-gate report --format html --window 24h   # exports print-ready HTML/PDF/SARIF audit report
```

See [USAGE.md](USAGE.md) for the full user manual and [SECURITY.md](SECURITY.md) for the threat model and security corpus.

## Claude Code & MCP

`agent-gate setup` automatically attaches `PreToolUse` (`Bash`, `Write`, `Edit`, `Read`, `WebFetch`) and `PostToolUse` hooks. To configure manually, drop this in `.claude/settings.json`:

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash|Write|Edit|Read|WebFetch",
        "hooks": [
          {
            "type": "command",
            "command": "agent-gate --policy ~/.config/agent-gate.yaml hook"
          }
        ]
      }
    ]
  }
}
```

If the payload has both `hook_event_name` and `tool_name`, `format: auto` prints the answer in Claude's native JSON format on stdout with exit 0:

```json
{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"agent-gate: blocked by rule block-curl-pipe-shell: piping a downloaded script into a shell"}}
```

Claude shows the ask or deny reason directly in chat. Agents with other payload shapes work too: `auto_extract: true` inspects common fields automatically, or you can point `command_path` and `extra_paths` at specific JSON paths with `format: generic` (stderr + exit 2).

For any stdio MCP server, put the gate in front of the process (or run `agent-gate mcp-wrap`):

```sh
agent-gate mcp-proxy -- node ./server.js
```

Each `tools/call` runs through the same central evaluator (including workspace jail, nested AST expansion, and write-body isolation). `tools/list` responses are checked for mid-session schema changes (rug pulls) and prompt injection in tool descriptions; `tools/call` responses are scanned for indirect prompt injection and invisible Unicode smuggling.

## Configuration

Policy resolution order: `--policy <file>`, else `AGENT_GATE_POLICY`, else `./agent-gate.yaml`, else `~/.config/agent-gate.yaml`.

```yaml
version: 1                          # Policy Schema v1 (omitted = v0.x compatibility mode)
extends: ~/.config/agent-gate.yaml  # optional: inherit global policy; local rules evaluate first
mode: enforce                       # or observe: log decisions, never block
autonomy: l2                        # l0 read-only | l1 supervised | l2 guarded | l3 auto-allow ask
self_protect: true                  # block tampering with policy, hook configs, or audit log
workspace_only: false               # set true to block Write/Edit outside current working directory
circuit_breaker:                    # stop runaway loops repeating identical commands (0 = off)
  max_repeats: 5
  window_secs: 60
command_path: tool_input.command
extra_paths:                        # optional fallbacks when command_path is absent
  - tool_input.file_path
  - tool_input.url
auto_extract: true                  # extract commands/paths/URLs from any JSON hook schema
format: auto                        # auto | claude | cursor | gemini | antigravity | generic

audit:
  path: ~/.local/share/agent-gate/audit.jsonl
  max_days: 30
  max_mb: 20
  # fail_closed: true               # optional: block tool execution if audit write fails

traffic:                            # optional local proxy & token monitor (`proxy` / `tui`)
  path: ~/.local/share/agent-gate/traffic.jsonl
  max_days: 14
  max_mb: 20
  idle_mins: 5                      # flag outbound API calls as [BG] after N idle minutes
  hourly_token_limit: 0             # hard 1h cap for `proxy` -> HTTP 429 (0 = unlimited)
  daily_token_limit: 0              # hard 24h cap for `proxy` -> HTTP 429 (0 = unlimited)
  hourly_usd_limit: 0.0             # hard 1h USD spend cap -> HTTP 429 (0.0 = unlimited)
  daily_usd_limit: 0.0              # hard 24h USD spend cap -> HTTP 429 (0.0 = unlimited)
  block_secrets: true               # outbound proxy DLP -> HTTP 403 on secret leak, 415 on gzip
  # allowed_hosts:                  # optional upstream egress allowlist
  #   - api.anthropic.com
  #   - "*.openai.com"

# sandbox:                          # optional OS sandbox overrides for `agent-gate sandbox`
#   deny_read:
#     - ~/Documents/keys
#   allow_hosts:                    # optional default domain allowlist for `--allow-host`
#     - api.anthropic.com

# broker:                           # optional Secret Broker (`run --broker`, OWASP ASI03)
#   enabled: true
#   bindings:
#     - env: MY_INTERNAL_TOKEN
#       allowed_hosts: [api.internal.example]

# taint:                            # cross-turn session taint tracking (OWASP ASI01/ASI02)
#   enabled: true
#   ttl_secs: 900
#   escalation: ask                 # Lethal Trifecta always blocks

# shield:                           # Universal PATH Shield mode (`agent-gate shield enable`)
#   mode: auto                      # auto | non-tty | all

# supply_chain:                     # Package install guard (OWASP ASI04)
#   enabled: true                   # offline typosquat/slopsquat + direct URL detection (< 0.1 ms)
#   verify: false                   # opt-in live OSV.dev malware/CVE + registry age check on installs
#   min_age_days: 30                # warn on brand-new packages published < N days ago
#   timeout_secs: 4
#   fail_closed: false
#   block_direct_urls: false

approval:                           # live TUI (`y`/`t`/`n`), native desktop popup, or Telegram
  local: auto                       # auto (desktop dialog; fails closed in SSH/CI) | off
  timeout_secs: 60
  lease_mins: 15
  # telegram:                       # optional remote Approve/Deny (token from env only)
  #   token_env: TELEGRAM_BOT_TOKEN
  #   chat_id: "123456789"
  #   allowed_user_ids: [123456789]

alerts:                             # optional webhook notifications
  webhook:
    url_env: AGENT_GATE_WEBHOOK_URL
    format: generic                 # generic | slack | discord
    on: [block, ask]
    timeout_secs: 3

rules:
  - name: block-destructive-rm
    pattern: '(?i)\brm\s+-[a-z]*(r[a-z]*f|f[a-z]*r)[a-z]*\s+(/|\*|~|\$HOME|\$\{HOME\})'
    action: block
    reason: destructive recursive delete of a broad path

  - name: block-write-env
    tool: Write                     # optional: match a single tool name
    pattern: '(?i)(^|/)\.env($|\.(local|prod|production|dev|development|staging|stage|test|secret|secrets|live|private|rc|override)$)'
    action: block
    reason: writing live environment secret files

  - name: ask-git-push
    pattern: '(?i)\bgit\s+push\b'
    action: ask
    reason: pushing commits to a remote
```

First match wins, so place narrow rules above broad ones. Both `audit` and `traffic` prune old entries atomically by age (`max_days`) and size cap (`max_mb`, keeping newest lines).

<!-- BEGIN:CLI-TABLE -->
| Command | Purpose |
| --- | --- |
| `setup [--mode <MODE>] [--pack <PACK>] [--agent <AGENT>] [--mcp] [--all] [--dry-run]` | Auto-discover installed AI agents (Claude, Cursor, Gemini, Antigravity, Codex, Windsurf + custom) and attach hooks |
| `unhook [--agent <AGENT>] [--dry-run]` | Remove agent-gate hooks from AI agent configurations |
| `mcp-wrap [--file FILE] [--undo] [--dry-run]` | Discover JSON, Zed JSONC, and Codex TOML configs and wrap stdio servers with mcp-proxy |
| `env` | Print a shell snippet (`eval "$(agent-gate env)"`) to guard any CLI agent via `ag <cmd>` |
| `mode <mode>` | Switch active policy mode (`observe` or `enforce`) in place |
| `allow [--tool <TOOL>] [--pattern <PATTERN>] [--command <COMMAND>] [--name <NAME>] [--reason <REASON>]` | Insert a narrow `allow` rule at the top of agent-gate.yaml (first-match override, lock-safe) |
| `status` | Show policy, detected connectors, discovered MCP configs, channels, and audit summary |
| `doctor [--fix] [--bom] [--json]` | Run a machine-wide guardrail health audit (and optional Agent Bill of Materials with --bom) |
| `report [--format <FORMAT>] [--window <WINDOW>] [--output FILE] [--pdf FILE]` | Export formal security & token reports as text, JSON, CSV, Markdown, HTML, SARIF, or PDF |
| `audit-verify [--file FILE]` | Verify the SHA-256 tamper-evident hash chain of audit.jsonl |
| `hook` | Evaluate a hook payload from stdin against the policy (provider-agnostic) |
| `check` | Validate policy syntax, regexes, rule hygiene, permissions, and env vars |
| `eval <command> [--tool <TOOL>]` | Dry-run a command against the policy (shows AST expansion if compiled with `ast`) |
| `init [--output FILE] [--mode <MODE>] [--pack <PACK>] [--force]` | Write a starter policy file from a built-in pack |
| `scan <path> [--json]` | Scan files for prompt injection, invisible Unicode smuggling, and secrets |
| `scan-installed [--json]` | Auto-discover and scan all installed agent skills, hooks, and MCP configs |
| `scan-repo <path> [--json]` | Scan a repository before opening an AI agent for pre-trust hooks, rogue MCP, and lifecycle scripts |
| `check-pkg <ecosystem> <package> [--offline] [--min-age-days <MIN-AGE-DAYS>] [--json]` | Verify a package for typosquatting, direct URLs, OSV.dev malware/CVEs, and registry age |
| `logs [--limit <LIMIT>] [--file FILE] [--action <ACTION>] [--json]` | Show recent audit log entries |
| `show-config [--json]` | Print the effective policy as YAML (or JSON with --json) |
| `mcp-proxy -- <CMD>` | Proxy an MCP server over stdio, gate tools/call, and scan tools/list + outputs |
| `mcp-http-proxy [--upstream URL] [--host <HOST>] [--port <PORT>]` | Proxy a remote HTTP / Streamable-HTTP / SSE MCP endpoint on loopback (`127.0.0.1`) |
| `wrap / run [--proxy] [--broker] [--upstream <UPSTREAM>] -- <CMD>` | Run any AI agent with SHELL pointing at agent-gate (alias: `run`) |
| `shell -- <CMD>` | Shell shim invoked via wrapped SHELL (evaluates `-c` command then execs real shell) |
| `lockfile <action> [--file FILE] [--global] [--probe]` | Manage supply-chain lockfile (`agent-gate.lock`) pinning MCP schemas and skills (`update` or `verify`) |
| `lock [--all]` | Lock agent-gate.yaml (and optionally hook configs with --all) at the OS level |
| `unlock [--all]` | Unlock OS-locked agent-gate.yaml (and optionally hook configs with --all) |
| `proxy [--host <HOST>] [--port <PORT>] [--upstream <UPSTREAM>] [--agent <AGENT>]` | Run opt-in local reverse proxy (127.0.0.1) to log outbound API calls and token counts |
| `sandbox [--no-net] [--allow-host DOMAIN] [--allow-write DIR] [--dry-run] -- <CMD>` | Run an AI agent inside an OS-level sandbox (macOS sandbox-exec / Linux bwrap / Windows AppContainer) |
| `shield <action> [--cmds <CMDS>]` | Enable, disable, or inspect vendor-agnostic Universal PATH Shield (`enable`, `disable`, `status`) |
| `autonomy <level>` | Inspect or switch the 4-tier Autonomy Dial (`l0` read-only, `l1` supervised, `l2` guarded, `l3` autonomous) |
| `undo <action> [--dir DIR] [--id ID] [--label TEXT] [--dry-run]` | Save, list, or restore workspace file snapshots (`save`, `list`, `restore`) |
| `tui [--tab <TAB>]` | Open the interactive Live Monitor TUI (Guard, Tokens & Traffic, Settings, Report) |
<!-- END:CLI-TABLE -->

`scan` rules live in `src/scan.rs`. Read them before trusting them.

### Telegram approval

`ask` rules can route to Telegram. Configure a bot and export the token:

```sh
export TELEGRAM_BOT_TOKEN="..."
```

Callbacks are verified against `chat_id`, optional `allowed_user_ids`, a 64-bit per-request nonce, and a SHA-256 request fingerprint. Missing tokens, HTTP errors, lock contention, or timeouts fail closed to `block`. No background poller is required; a lock file in `~/.local/share/agent-gate/` serializes parallel hooks and persists the update offset.

### Webhook alerts

Set `alerts.webhook` and export the webhook URL (never store URLs with tokens in YAML):

```sh
export AGENT_GATE_WEBHOOK_URL="https://..."
```

Commands are redacted before leaving the machine, and webhook URLs are scrubbed from error output. Delivery is best-effort with a short timeout so an unreachable endpoint never stalls the agent.

## Security & Limits

Run the reproducible bypass and false-positive corpus locally:

```sh
cargo test --locked --features ast --test corpus
```

See [SECURITY.md](SECURITY.md) for the full threat model (what `agent-gate` enforces vs. out-of-scope threats) and vulnerability disclosure instructions. Key limits:

- **Hook-only mode is cooperative:** without `agent-gate sandbox`, commands run as your OS user; an agent that bypasses hooks or invokes `/bin/sh` directly instead of `$SHELL` avoids hook checks. Use `agent-gate sandbox` when you need kernel-enforced filesystem and network isolation.
- **Kernel `--allow-host` egress bridge is macOS-only:** `agent-gate sandbox` enforces filesystem, secret-read, and `--no-net` kernel isolation across macOS (`sandbox-exec`), Linux (`bwrap`), and Windows (AppContainer + Job Objects); `--allow-host` requires macOS Seatbelt and fails closed on Linux/Windows with guidance to use `--no-net` or `run --proxy` with `traffic.allowed_hosts`.
- **Shell analysis is static:** semantic normalization + `tree-sitter-bash` AST catch pipes, `$(...)`, `sudo`/`env`, `/bin/bash -x -c`, `eval`, and heredocs, but cannot predict dynamic runtime `$VAR` expansion or arbitrary compiled binaries.
- **Rules need local tuning:** built-in packs (`default`, `strict`, `paranoid`) are starting baselines. Review and adapt them to your workflow.

## Roadmap

Planned milestones for `v3.0.0` are tracked publicly on the [GitHub Project Board](https://github.com/users/UnknownDevBUG/projects/9), [Milestones](https://github.com/UnknownDevBUG/agent-gate/milestones), and [ROADMAP.md](ROADMAP.md):

- **`v2.3.0` (Package Supply-Chain Guard, shipped):** `agent-gate check-pkg` + `supply_chain:` guard (`ASI04`) catching offline typosquatting/slopsquatting and direct URL/git installs across npm, PyPI, and Cargo, opt-in live OSV.dev malware/CVE and registry age/404 verification, package-manager PATH Shield shims, and `scan-repo` install/build-hook checks (`package.json`, `setup.py`, `pyproject.toml`, `build.rs`)
- **`v2.2.0` - `v2.2.1` (Windows Native Kernel Sandbox & 100% Modular Codebase, shipped):** Native Windows AppContainer + Job Objects sandbox ([#29](https://github.com/UnknownDevBUG/agent-gate/issues/29)) with sealed DACLs, verbatim RAII restoration, `--no-net` blocking, real `windows-latest` CI isolation tests, and `100%` modular codebase (`<= 500` LOC/file, `<= 120` LOC/fn, zero legacy exceptions)
- **`v2.1.0` - `v2.1.2` (Safe Autonomy & Zero-Friction Approval, shipped):** Autonomy Dial (`L0`–`L3`), hard USD cost cap (`HTTP 429`), copy-on-write `agent-gate undo` snapshots ([#28](https://github.com/UnknownDevBUG/agent-gate/issues/28)), live in-TUI approval (`y`/`t`/`n`), native desktop dialog + 15m lease, one-step human auto-relock, `agent-gate setup --all`, PATH binary-shadow check, and shield self-hook loop fix
- **`v2.0.1` (Universal Shield, Report TUI & Structural Discovery, shipped):** `agent-gate shield` (multi-call PATH shims + behavioral modes), native Antigravity & Codex hooks, interactive TUI `[4] Report` tab, Structural Discovery scanner (`src/scan/`), `sha2`/`httparse` consolidation, and circuit-breaker / scanner precision fixes
- **`v2.0.0` (Zero-Trust runtime core, shipped):** `sandbox --allow-host` ([#23](https://github.com/UnknownDevBUG/agent-gate/issues/23)), Secret Broker credential injection ([#24](https://github.com/UnknownDevBUG/agent-gate/issues/24)), cross-turn Session Taint ([#25](https://github.com/UnknownDevBUG/agent-gate/issues/25)), `agent-gate.lock` supply-chain lockfile ([#26](https://github.com/UnknownDevBUG/agent-gate/issues/26)), and remote HTTP/SSE MCP proxy ([#27](https://github.com/UnknownDevBUG/agent-gate/issues/27))
- **`v3.0.0` (Team Governance & Multi-Agent Trust):** Multi-agent privilege boundaries (`parent_session_id` capability attenuation) and Ed25519 signed compliance receipts ([#30](https://github.com/UnknownDevBUG/agent-gate/issues/30))

## Star History

<a href="https://star-history.com/#UnknownDevBUG/agent-gate&Date">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://api.star-history.com/svg?repos=UnknownDevBUG/agent-gate&type=Date&theme=dark" />
    <source media="(prefers-color-scheme: light)" srcset="https://api.star-history.com/svg?repos=UnknownDevBUG/agent-gate&type=Date&theme=light" />
    <img alt="Star History Chart" src="https://api.star-history.com/svg?repos=UnknownDevBUG/agent-gate&type=Date&theme=light" />
  </picture>
</a>

## Developing

Want to contribute or run locally? See [CONTRIBUTING.md](CONTRIBUTING.md).

<a href="https://github.com/UnknownDevBUG/agent-gate/graphs/contributors">
  <img src="https://contrib.rocks/image?repo=UnknownDevBUG/agent-gate" alt="Contributors" />
</a>

## License

Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).

Copyright 2026 [UnknownDevBUG](https://github.com/UnknownDevBUG). Forks and derivative works must retain `LICENSE` and `NOTICE`.
