# Usage Guide — agent-gate

`agent-gate` sits between an AI coding agent and your machine. It reads a hook payload,
evaluates rules in order (`allow` / `ask` / `block`), writes a redacted audit entry, and
exits.

Everything is designed to **fail closed**: missing policy, invalid JSON, bad regex,
approval error, or timeout all resolve to block.

## 1. Install

**One-line installer** (macOS Apple Silicon/Intel & Linux x86_64 — downloads `--features ast`
release binary and verifies SHA-256 checksum):

```sh
curl -LsSf https://raw.githubusercontent.com/UnknownDevBUG/agent-gate/main/install.sh | sh
```

**Manual from Releases** (macOS Apple Silicon/Intel, Linux x86_64, Windows x86_64):

```sh
# Verify checksum and GitHub build provenance before installing
sha256sum -c SHA256SUMS.txt --ignore-missing
gh attestation verify agent-gate-v1.4.0-aarch64-apple-darwin -R UnknownDevBUG/agent-gate

install -m 0755 agent-gate-v1.4.0-aarch64-apple-darwin ~/.local/bin/agent-gate
agent-gate --version
```

**From source** (Rust 1.89+):

```sh
cargo install --path . --locked                  # minimal build, no C toolchain
cargo install --path . --locked --features ast   # adds tree-sitter-bash AST expansion
```

## 2. Five-minute automated rollout

```sh
# Auto-discovers Claude Code / Cursor / Gemini CLI, creates ~/.config/agent-gate.yaml
# (strict pack, observe mode), backs up existing JSON configs, and injects hooks:
agent-gate setup

agent-gate status                 # inspect hooked agents, policy, and audit counts
agent-gate scan-installed         # scan existing agent skills, hooks, and MCP configs
agent-gate eval "rm -rf /"        # dry-run a command (exit 2)
```

1. Start in `mode: observe` — decisions are logged without blocking real work.
2. Review `agent-gate logs` or `agent-gate tui` and tune rules for your workflow.
3. Switch to active blocking in one command: `agent-gate mode enforce`.
4. To remove hooks cleanly at any time: `agent-gate unhook`.

Hook exit codes: `0` allow (or Claude native JSON output), `2` block / ask-denied / error.

## 3. Policy file

Resolution order: `--policy <file>` -> `AGENT_GATE_POLICY` -> `./agent-gate.yaml` -> `~/.config/agent-gate.yaml`.

Built-in packs (`--pack default | strict | paranoid`) are available in both `setup` and `init`.
`self_protect: true` (default) blocks agent attempts to tamper with your policy file, agent
hook configs, or audit log, or to run `agent-gate unhook` / `agent-gate mode observe`.

```yaml
mode: enforce                     # observe | enforce
format: auto                      # auto | claude | generic
command_path: tool_input.command  # primary JSON dot-path
extra_paths:                      # optional fallbacks when command_path is absent
  - tool_input.file_path
  - tool_input.url

audit:
  path: ~/.local/share/agent-gate/audit.jsonl
  max_days: 30                    # 0 disables pruning
  fail_closed: false              # optional: set true to block if audit log cannot be written

approval:                         # optional; without this, `ask` fails closed
  timeout_secs: 60
  telegram:
    token_env: TELEGRAM_BOT_TOKEN
    chat_id: "123456789"
    allowed_user_ids: [123456789] # optional allowlist of Telegram user IDs

alerts:                           # optional best-effort webhook
  webhook:
    url_env: AGENT_GATE_WEBHOOK_URL
    format: generic               # generic | slack | discord
    on: [block, ask]
    timeout_secs: 3

rules:
  - name: block-destructive-rm
    pattern: '(?i)\brm\s+-[a-z]*r[a-z]*f[a-z]*\s+(/|\*|~)'
    action: block                 # allow | ask | block
    reason: destructive recursive delete of a broad path

  - name: block-write-env
    tool: Write                   # optional: only match this tool name
    pattern: '(?i)(^|/)\.env(\.|$)'
    action: block
    reason: writing environment secret files
```

- Rules are checked top to bottom; **first match wins**.
- Patterns use Rust's `regex` crate (linear-time, no backtracking/ReDoS, no lookaround).
- Run `agent-gate check` after editing to catch invalid regexes, duplicate names, shadowed
  rules, world-writable policy permissions, or missing environment variables.

## 4. Commands

| Command | Purpose |
| --- | --- |
| `agent-gate hook` | Evaluate JSON payload on stdin |
| `agent-gate check` | Validate policy YAML, regexes, hygiene, permissions, and env vars |
| `agent-gate eval "<cmd>" [--tool T]` | Dry-run a command and print AST expansions (`0` allow, `2` ask/block) |
| `agent-gate init [--output F] [--mode M] [--force]` | Create a starter policy file |
| `agent-gate scan <path> [--json]` | Scan skills/configs for prompt injection, invisible Unicode smuggling, and secrets (`1` if findings) |
| `agent-gate logs [--limit N] [--file F] [--action A] [--json]` | View recent audit records (UTC timestamps) |
| `agent-gate show-config [--json]` | Print effective policy as YAML (or JSON) |
| `agent-gate mcp-proxy -- <server-cmd>` | Gate MCP stdio `tools/call` and inspect `tools/list` |
| `agent-gate wrap -- <agent-cmd>` | Run agent with `SHELL` pointed at the shim |
| `agent-gate shell <args...>` | Shim invoked via wrapped `SHELL` |
| `agent-gate tui` | Interactive audit viewer |

### TUI shortcuts (Live Monitor)

- `j` / `k` or `Up` / `Down` — move selection (`PgUp`/`PgDn`, `g`/`G` jump top/bottom)
- `f` — cycle action filter (`all` -> `block` -> `ask` -> `warn` -> `allow`)
- `a` — cycle agent/provider filter (`all`, `claude`, `cursor`, `gemini`, `windsurf`, `mcp-proxy`, ...)
- `/` — live search across command, rule, agent, tool, and reason (`Enter`/`Esc` exit search)
- `p` — pause / resume live 500ms auto-refresh
- `c` — clear search and filters
- `r` — reload `audit.jsonl` and refresh RSS immediately
- `q` / `Esc` — quit

## 5. Connecting agents

### Claude Code

Add a `PreToolUse` hook in `.claude/settings.json`:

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

With `format: auto`, payloads containing `hook_event_name` and `tool_name` receive Claude's
native `permissionDecision` (`ask` or `deny`) on stdout with exit code `0`, so Claude prompts
you in the chat instead of aborting the session.

### MCP servers

Wrap any stdio MCP server:

```sh
agent-gate --policy ~/.config/agent-gate.yaml mcp-proxy -- npx -y @modelcontextprotocol/server-filesystem /tmp
```

- `tools/call`: evaluates the tool name, JSON arguments, and every nested string value
  (including AST expansion when built with `--features ast`). Blocked calls return a
  JSON-RPC `-32000` error without reaching the server.
- `tools/list`: fingerprints tool definitions and warns/audits if a tool's description or
  schema changes mid-session (rug pull) or contains prompt-injection / invisible Unicode
  smuggling.

### Shell wrapper (best effort)

For agents without native hooks:

```sh
agent-gate --policy ~/.config/agent-gate.yaml wrap -- <agent-command>
```

`wrap` points `SHELL` at `~/.local/share/agent-gate/shell-wrapper`, which checks `-c`
commands before `exec`-ing your real shell. Nested `wrap` invocations are guarded against
recursion.

## 6. Out-of-band Telegram approval

For generic hooks, `mcp-proxy`, or `shell` (where there is no native in-chat approval):

1. Create a bot with `@BotFather` and note your `chat_id` (and optionally your numeric
   user ID for `allowed_user_ids`).
2. Export the token in your shell — never write it in `agent-gate.yaml`:
   ```sh
   export TELEGRAM_BOT_TOKEN="123456:..."
   ```
3. Configure `approval.telegram` in your policy and verify with `agent-gate check`.

Security properties:
- Every request generates a 64-bit OS-entropy nonce.
- Incoming callbacks must match the nonce, configured `chat_id`, and `allowed_user_ids`
  (when set).
- Long-polling (`getUpdates`) is serialized with a lock file and persisted offset under
  `~/.local/share/agent-gate/`.
- Commands are redacted before leaving your machine; after decision or timeout the buttons
  are cleared with the final status.
- Any error or timeout fails closed (blocks).

## 7. Webhook alerts

Configure `alerts.webhook` and export the URL:

```sh
export AGENT_GATE_WEBHOOK_URL="https://hooks.slack.com/services/..."
```

Choose `format: generic`, `slack`, or `discord`. Commands are redacted before sending, and
the webhook URL is scrubbed from stderr if delivery fails.

## 8. Shell AST expansion (`--features ast`)

Regex alone is easy to bypass with pipes or nested shells. When built with `--features ast`,
`agent-gate` parses commands with `tree-sitter-bash` and evaluates both the original command
and every extracted sub-command:

- Pipeline stages (`curl ... | sh`)
- Command and process substitutions (`$(...)`, `<(...)`)
- Shell heredocs (`bash <<'EOF' ... EOF`, `sh <<EOF ... EOF`)
- Nested shells with paths and flags (`/bin/bash -x -c '...'`, `bash -lc '...'`, `sh -c -- '...'`, `bash -c $'...'`)
- Transparent launcher prefixes (`sudo`, `env`, `env -S`, `command`, `exec`, `nohup`, `time`, `timeout`, `nice`, `stdbuf`, `builtin`, `xargs`)
- Quote/hex obfuscation (`r'm' -fr /`, `$'r\x6d' -rf /`) and `eval` payloads

In **all builds** (with or without `--features ast`), `agent-gate` also normalizes parsed `rm`
and `git` arguments so flag permutations (`rm -fr /`, `rm -r -f /`, `rm --recursive --force /`,
`rm -rf $HOME`) and global git flags (`git -C <dir> push`) match policy rules reliably while
safe commands (`rm file.txt`, `rm -rf ./build`, `git -C <dir> status`) pass. For file-mutating
tools (`Write`, `Edit`, `write_file`, `edit_file`), file body contents are excluded from shell
rule matching so documentation or tests mentioning `rm -rf /` do not false-positive.

Inspect what AST and argument normalization extract on any command with `agent-gate eval "<command>"`,
and verify the public bypass/false-positive corpus with `cargo test --test corpus`.

## 9. Audit log, SHA-256 hash chain, and privacy

- Written as JSONL to `audit.path` (default `~/.local/share/agent-gate/audit.jsonl`).
- Every entry is chained via pure-Rust SHA-256 (`prev_hash` + `hash`). Run `agent-gate audit-verify`
  to detect edited, inserted, or deleted log lines.
- Common secrets (API keys, `Authorization` headers, `Bearer` tokens, quoted/unquoted
  `password=`/`token=`/`secret=`, URL `user:pass@`, GitHub/Anthropic/OpenAI/AWS/Slack/Telegram
  tokens) are redacted before writing to disk, stderr, Telegram, or webhooks.
- Both `audit` and `traffic` logs are pruned atomically by age (`max_days`) and size cap
  (`max_mb`, keeping newest entries).

## 10. Hardening, OS Sandbox, Token Monitor, and Health Audit (`v1.0`–`v1.4`)

- **Policy Schema v1 (`version: 1`):** v1.x guarantees backward compatibility for all `version: 1`
  and legacy v0.x policies (omitted `version`). Unknown future versions fail closed; `agent-gate check`
  and `agent-gate doctor` report migration hints and unknown top-level key typos.
- **OS Policy Lock:** `agent-gate lock` (`--all` to include hook configs) locks `agent-gate.yaml`
  at the OS level (`chflags uchg` on macOS / `chmod 0444` on Linux); unlock with `agent-gate unlock`.
- **OS Kernel Sandbox:** `agent-gate sandbox [--no-net] [--allow-write <DIR>] -- <agent>` runs any
  agent inside macOS `sandbox-exec` or Linux `bwrap`, denying reads to `~/.ssh`, `~/.aws`, `~/.gnupg`,
  `~/.kube`, `~/.config/gh`, `~/.netrc`, `~/.npmrc`, `~/.pypirc`, live workspace `.env`/private keys
  (while allowing `.env.example`/`.sample`/`.template`), and optional `sandbox.deny_read` paths in
  YAML, while bounding writes to `$PWD` + temp/cache + agent session dirs (keeping `agent-gate.yaml`
  and hook configs read-only).
- **Per-Repo Policy Inheritance:** add `extends: ~/.config/agent-gate.yaml` to `./agent-gate.yaml`
  so repo-specific rules evaluate first while inheriting global defaults.
- **Workspace Jail & Loop Circuit Breaker:** set `workspace_only: true` to block `Write`/`Edit`
  outside `$PWD` (including symlink and dangling-symlink escapes), and tune
  `circuit_breaker: { max_repeats: 5, window_secs: 60 }` to stop loops.
- **Pre-Trust Repository Scanner:** run `agent-gate scan-repo [DIR]` after `git clone`/`git pull`
  to catch repo-level hooks, `*_BASE_URL` endpoint hijacks, auto-executed `.mcp.json` / unpinned
  `npx`, VS Code `folderOpen` tasks, npm install scripts, and poisoned `.cursorrules`/`CLAUDE.md`.
- **PostToolUse Guard:** `agent-gate setup` attaches `PostToolUse` (Claude) and `AfterTool` (Gemini)
  to block indirect prompt injection and invisible Unicode smuggling in tool outputs.
- **Background Traffic, Outbound DLP & Token Monitor:** run `agent-gate tui` (`[1] Guard`, `[2] Tokens & Traffic`,
  `[3] Settings`, `[?] About`). Local session logs load with `0 MB` idle footprint; optionally start
  `agent-gate proxy --port 4318` (loopback `127.0.0.1` only, zero root-CA, never logs auth headers
  or prompt bodies, blocks outbound secret leaks with HTTP `403` when `traffic.block_secrets: true`,
  supports optional `traffic.allowed_hosts` egress allowlisting, and enforces
  `traffic.hourly_token_limit` / `daily_token_limit` with HTTP `429`).
- **Health Audit & Reports:** run `agent-gate doctor --bom` to verify 8 security checks + Agent Bill
  of Materials, and `agent-gate report --format text|json|csv --window 24h` to export summaries.

## 11. Known limits

- `hook` and `wrap` are a policy layer; pair them with `agent-gate sandbox` (or a container)
  when running untrusted code that might invoke `python -c` or `/bin/sh` directly.
- AST expansion normalizes absolute binary paths (`/bin/rm` -> `rm`) but does not evaluate
  runtime `$VAR` values or PowerShell.
- Desktop apps with hardcoded API URLs and certificate pinning bypass `agent-gate proxy`
  (token visibility relies on local session logs if the app writes them).
