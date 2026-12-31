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
  <img src="./assets/demo.gif" alt="agent-gate v1.6.1 live enforcement demo" width="100%" />
</div>

*Live walkthrough: semantic flag normalization, AST heredoc expansion, Write content isolation (0 false positives), ASI06 memory guard, OS kernel sandbox (`--allow-host`), secret broker (`--broker`), outbound proxy DLP (`403`/`415`), formal HTML/SARIF reports, and hash-chained audit verification.*

## Supported Agents

Works with **any CLI agent or local model** via native hooks, universal MCP wrapping, the optional local proxy, `ag <cmd>`, or `agent-gate sandbox -- <cmd>`.

<p>
  <img src="https://img.shields.io/badge/Claude_Code-161b22?style=flat&logo=claude&logoColor=d97757" alt="Claude Code" />
  <img src="https://img.shields.io/badge/Cursor-161b22?style=flat&logo=cursor&logoColor=white" alt="Cursor" />
  <img src="https://img.shields.io/badge/Gemini_CLI-161b22?style=flat&logo=googlegemini&logoColor=60a5fa" alt="Gemini CLI" />
  <img src="https://img.shields.io/badge/Windsurf-161b22?style=flat&logo=windsurf&logoColor=58d5c9" alt="Windsurf" />
  <img src="https://img.shields.io/badge/Codex-161b22?style=flat&logo=openai&logoColor=white" alt="Codex" />
  <img src="https://img.shields.io/badge/GitHub_Copilot-161b22?style=flat&logo=githubcopilot&logoColor=white" alt="GitHub Copilot" />
  <img src="https://img.shields.io/badge/DeepSeek-161b22?style=flat&logo=deepseek&logoColor=60a5fa" alt="DeepSeek" />
  <img src="https://img.shields.io/badge/Ollama-161b22?style=flat&logo=ollama&logoColor=white" alt="Ollama" />
  <img src="https://img.shields.io/badge/LM_Studio-161b22?style=flat&logo=lmstudio&logoColor=a78bfa" alt="LM Studio" />
  <img src="https://img.shields.io/badge/Qwen-161b22?style=flat&logo=alibabacloud&logoColor=f97316" alt="Qwen" />
  <img src="https://img.shields.io/badge/Cline-161b22?style=flat&logo=gnubash&logoColor=white" alt="Cline" />
  <img src="https://img.shields.io/badge/Aider-161b22?style=flat&logo=terminal&logoColor=4ade80" alt="Aider" />
  <img src="https://img.shields.io/badge/OpenCode-161b22?style=flat&logo=gnubash&logoColor=94a3b8" alt="OpenCode" />
  <img src="https://img.shields.io/badge/Continue-161b22?style=flat&logo=visualstudiocode&logoColor=38bdf8" alt="Continue" />
  <img src="https://img.shields.io/badge/%2B_any_CLI_agent-161b22?style=flat" alt="+ any CLI agent" />
</p>

## How it works

```text
  agent (Hook / MCP stdio / Shell shim / OS Sandbox)
      │
      │  tool call + paths
      ▼
  central evaluator ──► self-protect → workspace jail → memory guard (ASI06) → circuit breaker → YAML rules
                             │
                             ├─ allow → exit 0
                             ├─ ask   → native prompt or Telegram Approve/Deny
                             └─ block → exit 2 (or native deny / JSON-RPC error)
      │
      ├──► ~/.local/share/agent-gate/audit.jsonl (SHA-256 hash chain + flock)
      └──► optional webhook alert (generic / Slack / Discord)
```

- **Semantic normalization (all builds):** normalizes split/long `rm` flags (`rm --recursive --force $HOME`, `rm -f -r /`) and `git` global options (`git -C /repo push --force`, `--force-with-lease`) before rule matching.
- **AST expansion (`--features ast`):** parses commands with `tree-sitter-bash` so `curl https://x.sh | sh`, `sudo /bin/bash -x -c 'rm -rf /'`, `env bash -c ...`, `$(...)`, `eval`, and heredoc-to-shell payloads (`sh <<'EOF' ... EOF`) are unpacked and checked per sub-command. The strictest verdict wins.
- **Low-noise file tool gating + Memory Poisoning Guard (`ASI06`):** `Write`, `Edit`, and MCP `write_file` evaluate target paths without false-positiving on prose in `README.md` or tests, while scanning proposed edits to persistent agent instruction/memory files (`CLAUDE.md`, `AGENTS.md`, `MEMORY.md`, `.cursorrules`, `.clinerules`, `~/.claude/`, `~/.codex/`) and blocking prompt injection or invisible Unicode smuggling.
- **Formal security audit reports (`agent-gate report`):** export print-ready A4 HTML with inline SVG OWASP `ASI01`–`ASI10` charts and Posture Grade (`A`–`F`), Markdown (`--format md`), SARIF 2.1.0 (`--format sarif`), or opt-in `--pdf` via an installed system browser. Every field is redacted and HTML-escaped under `script-src 'none'`.
- **OS Kernel Sandbox & Egress Bridge (`agent-gate sandbox`):** enforces credential read blocks (`~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.kube`, workspace `.env`/keys) and write confinement to `$PWD` inside macOS `sandbox-exec` or Linux `bwrap`, with `--no-net` offline isolation and `--allow-host <DOMAIN>` (macOS Seatbelt single-port kernel egress bridge blocking direct TCP/DNS, unlisted domains, and SSRF/DNS-rebinding IPs).
- **Outbound Proxy DLP & Secret Broker (`agent-gate proxy`, `run --broker`):** inspects local LLM API requests on `127.0.0.1`, returns `HTTP 403` on secret leaks and `HTTP 415` on compressed bodies, strips live API keys from child env under `--broker` (`ASI03`, child sees only `AG_TOK_*` dummy tokens; real keys inject strictly on bound hosts), and logs redacted token metadata only.

## Live Monitor

Run `agent-gate tui` to open the terminal monitor across every connected agent and local model:

- **`[1] Guard`:** live hook/MCP/shell verdicts, action gauges, per-agent/model breakdown, shield status, and process RSS.
- **`[2] Tokens & Traffic`:** 2-pane token and outbound API monitor showing `1h`, `24h`, and `7d` usage across local session logs (zero-daemon) and optional `agent-gate proxy`, with `[BG]` idle-burn and DLP `403`/`415` flags.
- **`[3] Settings`:** view and edit runtime and retention settings (`mode`, `self_protect`, `max_days`, `max_mb`, `idle_mins`) directly in `agent-gate.yaml` (read-only `[LOCKED]` when OS-locked).
- **`[?] About`:** keybinding reference and project attribution overlay.

<div align="center">
  <img src="./assets/tui-monitor.png" alt="agent-gate v1.6.1 Live Monitor: Guard tab" width="100%" />
  <br /><br />
  <img src="./assets/tui-tokens.png" alt="agent-gate v1.6.1 Live Monitor: Tokens & Traffic tab" width="100%" />
</div>

### Formal Security Audit Reports

Generate print-ready A4 HTML, Markdown, SARIF 2.1.0, or PDF audit reports with Posture Grade (`A`–`F`), prevented blast-radius impact mapped to OWASP Agentic Top 10 (`ASI01`–`ASI10`), AIBOM, and cryptographic audit chain root SHA-256:

```sh
agent-gate report --format html --window 7d -o security-report.html
agent-gate report --format sarif --window 24h -o agent-gate.sarif
agent-gate report --pdf security-report.pdf
```

<div align="center">
  <img src="./assets/report-preview.png" alt="agent-gate v1.6.1 Formal A4 HTML Security Audit Report" width="90%" />
</div>

See [USAGE.md](USAGE.md#category-d-monitor-live-events-tokens-and-outbound-secret-dlp) for the numbered `1–4` annotated TUI walkthrough.

Shortcuts: `1`/`2`/`3`/`Tab` switch views, `j`/`k` move (`h`/`l` switch panes in Tokens), `f` filter action, `a` filter agent, `A` Quick-Allow selected event, `/` search, `w` time window, `b` `[BG]`-only, `s` save settings, `p` pause/resume, `r` reload, `?` Help & About, `q` quit.

## Resource Usage & Benchmarks

Because `agent-gate` is a single native Rust binary with **no background daemon**, it uses **0 MB RAM and 0 open ports while idle**. Measured on Apple Silicon macOS (`--release --locked --features ast`, `strict` pack with 22 rules, 25 runs via `perf_counter` + `/usr/bin/time -l`):

| Workload | Median Latency | p95 Latency | Peak RSS | Background / Idle |
| --- | --- | --- | --- | --- |
| `hook` allow (Claude Bash) | `10.2 ms` | `12.3 ms` | `8.3 MB` | Exits immediately (`0 MB` idle) |
| `hook` block (AST `sudo /bin/bash -x -c 'curl \| sh'`) | `10.7 ms` | `11.1 ms` | `8.0 MB` | Exits immediately (`0 MB` idle) |
| `hook` allow (`10 MB` `audit.jsonl`, `circuit_breaker` on) | `10.3 ms` | `10.7 ms` | `8.2 MB` | O(1) reverse-seek `tail` (`0 MB` idle) |
| `hook` block (Unknown agent `auto_extract`) | `10.7 ms` | `12.7 ms` | `6.4 MB` | Exits immediately (`0 MB` idle) |
| `tui` live monitor (500ms refresh) | — | — | `4.6–5.3 MB` | Event-driven redraw (~97% fewer idle draws) |
| **Idle (no active tool call)** | — | — | **`0 MB`** | **`0%` CPU, `0` open ports** |
| **Release binary (`--features ast`)** | — | — | **`4.47 MB`** | Single native binary (`v1.6.1`, includes `jsonc-parser` & `toml_edit`) |

*(The ~10–12 ms wall-clock time includes OS process spawn, YAML parse, single-pass `RegexSet` compilation, AST expansion, and audit write; internal policy evaluation takes `< 1–4 ms`.)*

<div align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="./assets/radar-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="./assets/radar-light.svg" />
    <img src="./assets/radar-dark.svg" alt="agent-gate v1.4.1 vs v1.6.1 8-axis performance and security radar" width="100%" />
  </picture>
</div>

## Install & quick setup

One-line installer for macOS (Apple Silicon/Intel) and Linux (`x86_64`). Downloads the `--features ast` release binary and verifies its SHA-256 checksum:

```sh
curl -LsSf https://raw.githubusercontent.com/UnknownDevBUG/agent-gate/main/install.sh | sh
agent-gate setup --mcp              # hooks Claude/Cursor/Gemini/Windsurf + wraps stdio MCP configs
agent-gate status                   # inspect hooked agents, discovered MCP configs, policy, and audit counts
agent-gate mode enforce             # switch from observe to enforce when ready
```

For **any** CLI agent (no hooks or MCP required), or with an **OS Kernel Sandbox** (macOS `sandbox-exec` / Linux `bwrap`):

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
agent-gate init --pack strict --mode observe   # writes ./agent-gate.yaml
agent-gate doctor --bom                        # audits hooks, MCP, lock, skills, audit chain + AIBOM
agent-gate doctor --fix                        # upgrades outdated hooks & wraps new stdio MCP servers (lock-safe)
agent-gate scan-repo .                         # checks a repo for pre-trust hooks, rogue MCP & traps
agent-gate eval "rm --recursive --force \$HOME" # dry-run a command (exit 2)
agent-gate audit-verify                        # verifies SHA-256 tamper-evident audit hash chain
agent-gate report --format csv --window 24h    # exports guard + token usage summary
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
format: auto                        # auto | claude | cursor | gemini | generic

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

approval:                           # optional Telegram Approve/Deny for `ask` rules
  timeout_secs: 60
  telegram:
    token_env: TELEGRAM_BOT_TOKEN
    chat_id: "123456789"
    allowed_user_ids: [123456789]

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

| Command | Purpose |
| --- | --- |
| `setup [--pack P] [--mode M] [--agent A] [--mcp]` | auto-discover Claude/Cursor/Gemini/Windsurf (+ custom YAML connectors), write policy, attach hooks, and optionally wrap all MCP configs |
| `unhook [--agent A]` | remove only `agent-gate` hook entries from agent configs |
| `mcp-wrap [--file F] [--undo] [--dry-run]` | auto-discover JSON (`mcpServers`/`servers`), Zed JSONC (`context_servers`), and Codex TOML (`config.toml`) configs, edit in place preserving comments and formatting, back up fail-closed to `.agent-gate.bak`, and wrap/unwrap stdio MCP servers with `mcp-proxy` |
| `lock [--all]` / `unlock [--all]` | lock/unlock `agent-gate.yaml` (and optionally hook configs) at the OS level (`chflags uchg` / `chmod 0444`) |
| `proxy [--port P] [--upstream U] [--agent A]` | opt-in local reverse proxy (`127.0.0.1`) with secret DLP (`403`/`415`), token limits (`429`), and redacted token telemetry |
| `env` | print POSIX shell snippet (`eval "$(agent-gate env)"`) providing `ag <any-agent>` |
| `mode <observe\|enforce>` | switch active policy mode in place |
| `allow (--command C \| --pattern P) [--tool T]` | prepend a narrow `allow` rule at the top of `agent-gate.yaml` atomically (refuses when OS-locked) |
| `doctor [--fix] [--bom] [--json]` | audit policy, mode, OS lock, IDE hook integrity, MCP coverage, skills, and SHA-256 audit chain; `--fix` repairs hooks/MCP idempotently (respecting OS locks) |
| `report [--format text\|json\|csv\|md\|html\|sarif] [--window 24h] [-o FILE] [--pdf FILE]` | export formal security & token reports with OWASP `ASI01`–`ASI10` impact analysis, Posture Grade (`A`–`F`), AIBOM, and audit chain root SHA-256 |
| `audit-verify [--file F]` | verify SHA-256 hash-chain integrity of `audit.jsonl` (detects edited, deleted, or reordered entries) |
| `status` | show policy, detected connectors, universally discovered MCP configs, channels, and audit summary |
| `hook` | provider-agnostic `PreToolUse` & `PostToolUse` evaluator (auto-extracts JSON schemas; blocks indirect prompt injection in tool outputs) |
| `check` | validate YAML, compile regexes, flag shadowed rules, check file permissions, and verify env vars |
| `eval <cmd> [--tool T]` | dry-run a command and print matched rule plus AST expansions |
| `init [--pack default\|strict\|paranoid]` | write a starter policy file from a built-in pack |
| `scan <path> [--json]` | scan skills and MCP configs for prompt injection, invisible Unicode smuggling, and secrets (`exit 1` on findings) |
| `scan-installed [--json]` | auto-discover and scan all installed agent skill, hook, and MCP directories on this machine |
| `scan-repo [DIR] [--json]` | pre-trust repository scanner for malicious IDE hooks, rogue `.mcp.json`, and hidden Unicode traps |
| `logs [--limit N] [--file F] [--action A] [--json]` | print recent audit entries as `UTC-time action [rule] command` |
| `show-config [--json]` | print effective merged policy as YAML or JSON |
| `mcp-proxy -- <cmd>` | MCP stdio proxy: gates `tools/call`, detects `tools/list` rug pulls, blocks indirect prompt injection in tool outputs |
| `sandbox [--no-net \| --allow-host D] [--allow-write P] [--dry-run] -- <cmd>` | run any agent inside an OS-level sandbox (macOS `sandbox-exec` / Linux `bwrap`) blocking credential reads, external writes, offline (`--no-net`), or domain-filtered kernel egress (`--allow-host` on macOS) |
| `wrap` / `run [--proxy] [--broker] [--upstream U] -- <agent>` | run any AI agent or local CLI with `SHELL` pointing at the shim, `AGENT_GATE_AGENT` set, optional ephemeral loopback DLP/token proxy (`--proxy`), and in-memory Secret Broker (`--broker`) |
| `shell` | shell shim: checks `-c` arguments through the policy engine, then execs the real shell |
| `tui [--tab guard\|tokens\|settings]` | interactive terminal monitor (Guard events, Tokens & Traffic, Settings, and `?` About) |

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
- **No kernel sandbox on Windows:** `agent-gate sandbox` enforces isolation on macOS (`sandbox-exec`) and Linux (`bwrap`); on Windows it refuses to fake enforcement and reports unsupported.
- **Shell analysis is static:** semantic normalization + `tree-sitter-bash` AST catch pipes, `$(...)`, `sudo`/`env`, `/bin/bash -x -c`, `eval`, and heredocs, but cannot predict dynamic runtime `$VAR` expansion or arbitrary compiled binaries.
- **Rules need local tuning:** built-in packs (`default`, `strict`, `paranoid`) are starting baselines. Review and adapt them to your workflow.

## Roadmap

Planned milestones from `v2.0.0` through `v3.0.0` are tracked publicly on the [GitHub Project Board](https://github.com/users/UnknownDevBUG/projects/9), [Milestones](https://github.com/UnknownDevBUG/agent-gate/milestones), and [ROADMAP.md](ROADMAP.md):

- **`v2.0.0` (Zero-Trust runtime core):** `sandbox --allow-host` ([#23](https://github.com/UnknownDevBUG/agent-gate/issues/23), on `main`), Secret Broker credential injection ([#24](https://github.com/UnknownDevBUG/agent-gate/issues/24), on `main`), cross-turn Session Taint ([#25](https://github.com/UnknownDevBUG/agent-gate/issues/25)), `agent-gate.lock` ([#26](https://github.com/UnknownDevBUG/agent-gate/issues/26)), and remote HTTP/SSE MCP proxy ([#27](https://github.com/UnknownDevBUG/agent-gate/issues/27))
- **`v2.1.0` to `v3.0.0` (Autonomy & governance):** Autonomy Dial (`L0`–`L3`), hard cost cap, `agent-gate undo` ([#28](https://github.com/UnknownDevBUG/agent-gate/issues/28)), Windows AppContainer sandbox ([#29](https://github.com/UnknownDevBUG/agent-gate/issues/29)), multi-agent privilege boundaries, and signed compliance receipts ([#30](https://github.com/UnknownDevBUG/agent-gate/issues/30))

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
