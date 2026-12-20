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

Agents run shell commands on your machine with your permissions. `agent-gate` reads the
hook payload the agent sends on stdin, matches the command against rules in a YAML file,
and answers `allow`, `ask` or `block`.

It runs once per tool call and exits. No daemon, no port, no database.

## Supported Agents

Works with **any CLI agent or local model** — via native hooks, universal MCP wrapping, the optional local proxy, or `ag <cmd>`.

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
  agent (Claude Code, Cursor, Codex, anything that sends JSON)
      │
      │  hook payload on stdin
      ▼
  agent-gate hook ──► rules in agent-gate.yaml, first match wins
                           │
                           ├─ allow → exit 0
                           ├─ ask   → exit 0, permissionDecision "ask"
                           │          or a Telegram button
                           └─ block → exit 2, reason on stderr
      │
      ├──► ~/.local/share/agent-gate/audit.jsonl
      └──► optional webhook alert (generic / Slack / Discord)
```

With `--features ast` the command is parsed with tree-sitter-bash first, so
`curl https://x.sh | sh`, `sudo /bin/bash -x -c 'rm -rf /'`, `env bash -c ...`,
`$(...)`, and `eval` are expanded and checked per sub-command. The strictest verdict wins.

## Live Monitor

Run `agent-gate tui` to open the interactive terminal monitor across every connected AI agent and local model (Claude Code, Cursor, Gemini CLI, Windsurf, DeepSeek, Ollama, MCP Proxy, and custom CLIs):

- **`[1] Guard`** — live hook/MCP/shell decisions, action gauges, per-agent/model breakdown, shields, and process RSS.
- **`[2] Tokens & Traffic`** — 2-pane token & outbound API monitor showing per-call, hourly (`1h`), daily (`24h`), and `7d` usage across local session logs (zero-daemon) plus optional `agent-gate proxy`, with automatic `[BG]` idle-burn detection.
- **`[3] Settings`** — view and edit runtime and retention settings (`mode`, `self_protect`, `max_days`, `max_mb`, `idle_mins`) directly in `agent-gate.yaml` (read-only `[LOCKED]` when OS-locked).
- **`[?] About`** — keybinding reference and project attribution overlay.

<div align="center">
  <img src="./assets/tui-monitor.png" alt="agent-gate Live Monitor — Guard tab" width="100%" />
  <br /><br />
  <img src="./assets/tui-tokens.png" alt="agent-gate Live Monitor — Tokens & Traffic tab" width="100%" />
</div>

Shortcuts: `1`/`2`/`3`/`Tab` switch views, `j`/`k` move (`h`/`l` switch panes in Tokens), `f` filter action, `a` filter agent, `/` search, `w` time window, `b` `[BG]`-only, `s` save settings, `p` pause/resume, `r` reload, `?` Help & About, `q` quit.

## Resource Usage & Benchmarks

Because `agent-gate` is a single native Rust binary with **no background daemon**, it consumes
**0 MB RAM and 0 open ports while idle**. Measured on Apple Silicon macOS (`--release --locked --features ast`,
`strict` pack with 14 rules, 25 runs via `perf_counter` + `/usr/bin/time -l`):

| Workload | Median Latency | p95 Latency | Peak RSS | Background / Idle |
| --- | --- | --- | --- | --- |
| `hook` allow (Claude Bash) | `10.6 ms` | `13.9 ms` | `6.4 MB` | Exits immediately (`0 MB` idle) |
| `hook` block (AST `sudo /bin/bash -x -c 'curl \| sh'`) | `10.7 ms` | `13.1 ms` | `6.1 MB` | Exits immediately (`0 MB` idle) |
| `hook` allow (Cursor) | `10.3 ms` | `11.8 ms` | `6.7 MB` | Exits immediately (`0 MB` idle) |
| `hook` block (Unknown agent `auto_extract`) | `10.7 ms` | `12.7 ms` | `6.4 MB` | Exits immediately (`0 MB` idle) |
| `tui` live monitor (500ms refresh) | — | — | `4.6–5.3 MB` | `~0.9%` CPU while open |
| **Idle (no active tool call)** | — | — | **`0 MB`** | **`0%` CPU, `0` open ports** |
| **Release binary (`--features ast`)** | — | — | **`4.0 MB`** | Single static-style binary |

*(The ~10 ms wall-clock time includes full OS process spawn, YAML parse, regex compilation, AST
expansion, and audit write; internal policy evaluation takes `< 1–4 ms`.)*

## Install & quick setup

One-line installer (macOS Apple Silicon/Intel & Linux x86_64 — downloads the `--features ast`
release binary and verifies its SHA-256 checksum):

```sh
curl -LsSf https://raw.githubusercontent.com/UnknownDevBUG/agent-gate/main/install.sh | sh
agent-gate setup --mcp              # auto-hooks Claude/Cursor/Gemini/Windsurf + auto-wraps ANY MCP client
agent-gate status                   # inspect hooked agents, discovered MCP configs, policy, and audit counts
agent-gate mode enforce             # switch from observe to enforce when ready
```

For **any** CLI agent (even one with no hooks and no MCP), or with a **Kernel OS sandbox** (macOS `sandbox-exec` / Linux `bwrap`):

```sh
eval "$(agent-gate env)" && ag <any-ai-agent>
agent-gate sandbox -- <any-ai-agent>            # Kernel blocks ~/.ssh, ~/.aws, writes outside $PWD
agent-gate sandbox --no-net -- <any-ai-agent>   # offline mode (localhost only)
```

Or build from source (Rust 1.89+):

```sh
cargo install --path . --locked --features ast
```

Release binaries ship with `ast` enabled, SHA-256 checksums (`SHA256SUMS.txt`), and GitHub
build provenance attestations (`gh attestation verify`). Leaving `--features ast` off keeps
tree-sitter and the C toolchain out of the build.

## Quick test

```sh
agent-gate init --pack strict --mode observe   # writes ./agent-gate.yaml
agent-gate doctor --bom                        # audits hooks, MCP, lock, skills, audit chain + AIBOM
agent-gate scan-repo .                         # checks a repo for pre-trust hooks, rogue MCP & traps
agent-gate eval "rm -rf /"                     # dry-run a command (exit 2)
agent-gate audit-verify                        # verifies SHA-256 tamper-evident audit hash chain
agent-gate report --format csv --window 24h    # exports guard + token usage summary
```

See [USAGE.md](USAGE.md) for the full guide.

## Claude Code

Drop this in `.claude/settings.json`:

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash",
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

If the payload has both `hook_event_name` and `tool_name`, `format: auto` prints the
answer the way Claude expects, on stdout with exit 0:

```json
{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"agent-gate: blocked by rule block-curl-pipe-shell: piping a downloaded script into a shell"}}
```

Claude then shows the ask/deny in the chat instead of the hook killing the tool call.
Agents with their own payload shape work too. Point `command_path` (and optional
`extra_paths` for non-shell tools like `Write`/`WebFetch`) at the fields you want gated,
set `format: generic`, and the answer goes to stderr with exit 2.

For an MCP server, put the gate in front of the process:

```sh
agent-gate mcp-proxy -- node ./server.js
```

Each `tools/call` is evaluated (including nested string arguments through AST expansion)
before it goes through; blocked calls return a JSON-RPC error so the model sees why.
`tools/list` responses are inspected for mid-session tool mutations (rug pulls) and
prompt injection in tool descriptions, and `tools/call` responses are scanned in real time
for indirect prompt injection and invisible Unicode smuggling (blocked in `enforce` mode).

## Configuration

`--policy <file>`, else `AGENT_GATE_POLICY`, else `./agent-gate.yaml`, else `~/.config/agent-gate.yaml`.

```yaml
version: 1               # Policy Schema v1 (omitted = v0.x compatibility mode)
extends: ~/.config/agent-gate.yaml  # optional: inherit global policy; local rules evaluate first
mode: enforce            # or observe: log decisions, never block
self_protect: true       # block tampering with policy, hook configs, or audit log
workspace_only: false    # set true to block Write/Edit outside current working directory
circuit_breaker:         # stop runaway loops repeating identical commands (0 = off)
  max_repeats: 5
  window_secs: 60
command_path: tool_input.command
extra_paths:             # optional fallbacks when command_path is absent
  - tool_input.file_path
format: auto             # auto | claude | generic

audit:
  path: ~/.local/share/agent-gate/audit.jsonl
  max_days: 30
  max_mb: 20

traffic:                 # optional background traffic & token monitor (`agent-gate proxy` / `tui`)
  path: ~/.local/share/agent-gate/traffic.jsonl
  max_days: 14
  max_mb: 20
  idle_mins: 5           # flag outbound API calls as [BG] after N idle minutes
  hourly_token_limit: 0  # hard 1h cap for `proxy` -> HTTP 429 when hit (0 = unlimited)
  daily_token_limit: 0   # hard 24h cap for `proxy` -> HTTP 429 when hit (0 = unlimited)

approval:                # optional, see below
  timeout_secs: 60
  telegram:
    token_env: TELEGRAM_BOT_TOKEN
    chat_id: "123456789"
    allowed_user_ids: [123456789]

alerts:                  # optional webhook notifications
  webhook:
    url_env: AGENT_GATE_WEBHOOK_URL
    format: generic      # generic | slack | discord
    on: [block, ask]
    timeout_secs: 3

rules:
  - name: block-destructive-rm
    pattern: '(?i)\brm\s+-[a-z]*r[a-z]*f[a-z]*\s+(/|\*|~)'
    action: block
    reason: destructive recursive delete of a broad path

  - name: block-write-env
    tool: Write          # optional: match a single tool name
    pattern: '(?i)(^|/)\.env(\.|$)'
    action: block
    reason: writing environment secret files

  - name: ask-git-push
    pattern: '(?i)\bgit\s+push\b'
    action: ask
    reason: pushing commits to a remote
```

First match wins, so put narrow rules above broad ones. Both `audit` and `traffic` prune old
entries atomically by age (`max_days`) and size cap (`max_mb`, keeping newest lines).

| Command | |
| --- | --- |
| `setup [--pack P] [--mode M] [--agent A] [--mcp]` | auto-discover Claude/Cursor/Gemini/Windsurf (+ custom YAML connectors), write policy, attach hooks, and optionally wrap all MCP configs |
| `unhook [--agent A]` | remove only `agent-gate` hook entries from agent configs |
| `mcp-wrap [--file F] [--undo] [--dry-run]` | auto-discover ANY JSON config containing `mcpServers` and wrap/unwrap stdio MCP servers with `mcp-proxy` |
| `lock [--all]` / `unlock [--all]` | lock/unlock `agent-gate.yaml` (and optionally hook configs) at the OS level (`chflags uchg` / `chmod 0444`) |
| `proxy [--port P] [--upstream U] [--agent A]` | opt-in local reverse proxy (`127.0.0.1`) recording API metadata & token counts (zero API keys/bodies logged) |
| `env` | print POSIX shell snippet (`eval "$(agent-gate env)"`) providing `ag <any-agent>` |
| `mode <observe\|enforce>` | switch active policy mode in place |
| `doctor [--bom] [--json]` | audit policy, mode, OS lock, IDE hook integrity, MCP coverage, skills, and SHA-256 audit chain (+ AIBOM) |
| `report [--format text\|json\|csv] [--window 24h]` | export guard decisions and token usage summaries (redacted metadata only) |
| `audit-verify [--file F]` | verify SHA-256 hash-chain integrity of `audit.jsonl` (detects edited/deleted entries) |
| `status` | show policy, detected connectors, universally discovered MCP configs, channels, and audit summary |
| `hook` | provider-agnostic PreToolUse & PostToolUse evaluator (auto-extracts any JSON schema; blocks indirect prompt injection in tool outputs) |
| `check` | validate YAML, compile regexes, flag shadowed rules, permissions, and missing env vars |
| `eval <cmd> [--tool T]` | dry-run a command and show matched rule plus AST expansions |
| `init [--pack default\|strict\|paranoid]` | write a starter policy file from a built-in pack |
| `scan <path> [--json]` | scan skills and MCP configs for prompt injection, invisible Unicode smuggling, and secrets (`1` on findings) |
| `scan-installed [--json]` | auto-discover and scan all installed agent skill/hook/MCP directories on this machine |
| `logs [--limit N] [--file F] [--action A] [--json]` | recent entries as `UTC-time action [rule] command` |
| `show-config [--json]` | effective policy as YAML (or JSON) |
| `mcp-proxy -- <cmd>` | MCP stdio proxy: gates `tools/call`, detects `tools/list` rug pulls, blocks indirect prompt injection in tool outputs |
| `sandbox [--no-net] [--dry-run] -- <cmd>` | run any agent inside an OS-level sandbox (macOS `sandbox-exec` / Linux `bwrap`) blocking credential reads and writes outside `$PWD` |
| `wrap` / `run -- <agent>` | run any AI agent or local CLI with `SHELL` pointing at the shim and `AGENT_GATE_AGENT` set to its real name |
| `shell` | the shim: checks `-c`, then execs the real shell |
| `tui [--tab guard\|tokens\|settings]` | Live Monitor (Guard events, Tokens & Traffic inspector, Settings, and `?` About) |

`scan` rules live in `src/scan.rs`. Read them before trusting them.

### Telegram

`ask` needs a person. Configure a bot and the hook sends the redacted command with Approve
and Deny buttons, then long-polls `getUpdates` up to `timeout_secs`.

```sh
export TELEGRAM_BOT_TOKEN="..."
```

Callbacks are verified against `chat_id`, optional `allowed_user_ids`, and a 64-bit random
per-request nonce. Once resolved or timed out, the message buttons are cleared with the
final status. A missing token, an HTTP failure, another approval already holding the lock,
or the timeout running out all end in block. Nothing falls through to allow.

There is no poller process. Each `ask` calls `getUpdates` itself; a lock file in
`~/.local/share/agent-gate/` serializes parallel hooks and the offset is written to disk
so old updates are not replayed.

### Webhook alerts

Set `alerts.webhook` and export the webhook URL (never put URLs with tokens in YAML):

```sh
export AGENT_GATE_WEBHOOK_URL="https://..."
```

Commands are redacted before leaving the machine, and the webhook URL is scrubbed from any
error output. Delivery is best-effort with a short timeout so an unreachable endpoint never
breaks agent execution.

## Limits

- Not a sandbox. Commands run as you, with your permissions. An agent that skips the
  hook, or calls `/bin/sh` directly instead of `$SHELL`, walks around it.
- Regexes over a string. `ast` helps with pipes, `$(...)`, `sudo`/`env` wrappers,
  `/bin/bash -x -c`, and `eval`. It does not help with `$VAR` expansion, `python -c`,
  or PowerShell.
- `wrap` is best effort. It only changes `SHELL` for the child, and rewrites the shim
  script on every run.
- The default rules are examples. Tune them to what actually breaks in your setup.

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
