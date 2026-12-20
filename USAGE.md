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
gh attestation verify agent-gate-v0.5.0-aarch64-apple-darwin -R UnknownDevBUG/agent-gate

install -m 0755 agent-gate-v0.5.0-aarch64-apple-darwin ~/.local/bin/agent-gate
agent-gate --version
```

**From source** (Rust 1.75+):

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

### TUI shortcuts (`htop`-style live monitor)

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
- Nested shells with paths and flags (`/bin/bash -x -c '...'`, `bash -lc '...'`, `bash -c $'...'`)
- Transparent launcher prefixes (`sudo`, `env`, `command`, `exec`, `nohup`, `time`)
- `eval` payloads

Inspect what AST extracts on any command with `agent-gate eval "<command>"`.

## 9. Audit log and privacy

- Written as JSONL to `audit.path` (default `~/.local/share/agent-gate/audit.jsonl`).
- Common secrets (API keys, `Authorization` headers, `Bearer` tokens, quoted/unquoted
  `password=`/`token=`/`secret=`, URL `user:pass@`, GitHub/Anthropic/OpenAI/AWS/Slack/Telegram
  tokens) are redacted before writing to disk, stderr, Telegram, or webhooks.
- Entries older than `audit.max_days` are pruned atomically (temp file + rename) with an
  O(1) first-line check so normal writes do not read the whole log.

## 10. Known limits

- `agent-gate` is defense-in-depth, not a kernel sandbox. Pair it with OS permissions or
  container isolation when running untrusted code.
- AST expansion does not evaluate runtime `$VAR` values, `python -c`, or PowerShell.
- An agent that invokes `/bin/sh` directly bypasses `wrap`.
