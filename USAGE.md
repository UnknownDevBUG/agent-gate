# Usage Guide: agent-gate

`agent-gate` sits between an AI coding agent and your machine. It inspects tool calls, shell commands, MCP requests, and outbound API traffic against a local YAML policy, writes a redacted SHA-256 audit log, and exits.

Every error path fails closed. A missing policy, invalid JSON, bad regex, approval timeout, or unavailable audit log (when `audit.fail_closed: true`) blocks execution.

```mermaid
flowchart LR
    Agent["AI Coding Agent"] -->|PreToolUse / PostToolUse| Hook["agent-gate hook"]
    Agent -->|JSON-RPC stdio| Mcp["agent-gate mcp-proxy"]
    Agent -->|HTTP / SSE MCP| McpHttp["agent-gate mcp-http-proxy"]
    Agent -->|"$SHELL -c / script"| Shell["agent-gate shell"]
    Agent -->|OS Kernel + --allow-host| Sbx["agent-gate sandbox"]
    Agent -->|HTTP 127.0.0.1 + --broker| Prx["agent-gate proxy (DLP + Broker)"]
    Hook --> Core["Central Pipeline + AST + Session Taint"]
    Mcp --> Core
    McpHttp --> Core
    Shell --> Core
    Lock["agent-gate.lock"] -.-> Mcp
    Core --> Audit["audit.jsonl (SHA-256 Chain)"]
    Prx --> Traffic["traffic.jsonl (Metadata Only)"]
    Audit --> Tui["agent-gate tui / report"]
    Traffic --> Tui
```

---

## 1. Install

### macOS (Apple Silicon and Intel)

Run the installer script to download the release binary with `--features ast` and verify its SHA-256 checksum:

```sh
curl -LsSf https://raw.githubusercontent.com/UnknownDevBUG/agent-gate/main/install.sh | sh
```

If `~/.local/bin` is not in your `PATH`, add it to `~/.zshrc`:

```sh
export PATH="$HOME/.local/bin:$PATH"
```

### Linux (`x86_64`)

Run the same installer script:

```sh
curl -LsSf https://raw.githubusercontent.com/UnknownDevBUG/agent-gate/main/install.sh | sh
```

To use `agent-gate sandbox` on Linux, install `bubblewrap` (`bwrap`) through your system package manager.

### Manual download and provenance verification (macOS, Linux, Windows)

Download the binary and `SHA256SUMS.txt` from [GitHub Releases](https://github.com/UnknownDevBUG/agent-gate/releases):

```sh
sha256sum -c SHA256SUMS.txt --ignore-missing
gh attestation verify agent-gate-v2.3.0-aarch64-apple-darwin -R UnknownDevBUG/agent-gate

install -m 0755 agent-gate-v2.3.0-aarch64-apple-darwin ~/.local/bin/agent-gate
agent-gate --version
```

> [!NOTE]
> On Windows (`x86_64-pc-windows-msvc`), hooks, policy evaluation, AST expansion, MCP proxy, proxy DLP, audit verification, TUI, and OS kernel sandboxing (`agent-gate sandbox` via native AppContainer + Job Objects) work natively without administrator privileges or Docker.

### Build from source (Rust 1.89+)

```sh
cargo install --path . --locked                  # minimal build, no C compiler needed
cargo install --path . --locked --features ast   # adds tree-sitter-bash AST expansion
```

---

## 2. Five-minute quickstart

1. Discover installed agents, create `~/.config/agent-gate.yaml` (`strict` pack, `observe` mode, with `approval.local: auto` desktop popup enabled), back up existing agent configs, and attach hooks plus MCP wrappers:
   ```sh
   agent-gate setup --pack strict --mcp
   ```
   Or configure everything in a single command (enforce policy + hooks + MCP wrap + PATH Shield + OS lock):
   ```sh
   agent-gate setup --all
   ```
2. Verify all 8 security checks and inspect your Agent Bill of Materials:
   ```sh
   agent-gate doctor --bom
   agent-gate doctor --fix   # idempotently upgrades hooks & wraps new MCP servers (respects OS locks)
   ```
3. Review events in `agent-gate logs` or `agent-gate tui` during normal work, then switch to active blocking and lock your policy at the OS level:
   ```sh
   agent-gate mode enforce
   agent-gate lock --all
   ```

> [!TIP]
> Start in `mode: observe` for one or two days to review decisions in `audit.jsonl` before blocking.
> While `agent-gate tui` is open in a human terminal, pending `ASK` prompts appear at the top of any tab (`y` Allow Once, `t` Allow 15m, `n` Deny), including over SSH.
> When TUI is closed and `approval.local: auto` is set, `ASK` opens a native desktop dialog and fails closed in SSH or CI sessions.
> In interactive human terminals, `agent-gate tui` (`s` / `A`) and `allow`/`mode`/`autonomy` unlock, save, and re-lock OS-locked policies in one step. Non-TTY and AI callers stay blocked.

---

## 3. Use cases by category

### Category A: Gate AI coding agents

`agent-gate setup` configures built-in hooks automatically:

| Agent | Hook events attached | Native response |
| --- | --- | --- |
| Claude Code | `PreToolUse` (`Bash\|Read\|Write\|Edit\|WebFetch`) and `PostToolUse` (`Read\|WebFetch\|Bash`) | Native JSON `ask` / `deny` (exit `0`) |
| Cursor | `beforeShellExecution` (`failClosed: true`) | Native JSON `allow` / `ask` / `deny` (exit `0`) |
| Gemini CLI | `BeforeTool` (`.*`) and `AfterTool` (`.*`) | Native JSON `allow` / `deny` (exit `0`) |
| Antigravity (`agy`) | `PreToolUse` (`*`) and `PostToolUse` (`*`) in `~/.gemini/config/hooks.json` | Strict protojson `allow` / `ask` / `deny` / `{}` (exit `0`) |
| Codex CLI | `PreToolUse` (`.*`) and `PostToolUse` (`.*`) in `~/.codex/hooks.json` (`AGENT_GATE_AGENT=codex`) | Native JSON `ask` / `deny` (exit `0`) |
| Windsurf | `pre_run_command` | Exit `2` + redacted stderr |
| Other CLI agents / local LLMs | `agent-gate wrap -- <cmd>` or custom YAML `connectors:` | Exit `2` + redacted stderr |

For any terminal agent without native hooks (Aider, Codex, DeepSeek, Ollama wrappers), either wrap one command (`agent-gate wrap -- <cmd>`) or enable the **Universal PATH Shield** once so every AI agent on the machine is intercepted automatically without per-vendor hook files:

```sh
# One-time machine-wide shield (macOS / Linux): human terminal commands pass through fast; AI calls are gated
agent-gate shield enable
agent-gate shield status
agent-gate shield disable   # clean uninstall (restores ~/.zshenv / ~/.zprofile)

# Or wrap a single agent invocation
agent-gate wrap -- <your-agent-command>
```

`shield` places lightweight symlinks (`rm`, `git`, `curl`, `wget`, `ssh`, `scp`, `nc`, `chmod`, `chown`, `sudo`, `sh`, `bash`, `zsh`, `python`, `python3`, `node`, and `osascript` on macOS) in `~/.local/share/agent-gate/shims/` pointing back to the single `agent-gate` binary (`argv[0]` multi-call dispatch). On each call it inspects the parent process tree natively (`proc_pidinfo` on macOS, `/proc` on Linux, `< 0.1 ms` with zero subprocess spawn): interactive human terminal commands `exec()` straight through, while commands spawned under AI agents (`antigravity`, `codex`, `claude`, `cursor`, `gemini`, `zed`, `ollama`, `external_agents/*`) or non-TTY subshells carrying AI/MCP environment markers are evaluated and logged live to `audit.jsonl`. Set `shield: { mode: non-tty }` in `agent-gate.yaml` (or `AGENT_GATE_SHIELD_MODE=non-tty`) to gate every non-interactive command regardless of process name.

`wrap` points `SHELL` at `~/.local/share/agent-gate/shell-wrapper`, checks `-c`, script files, and piped `-s` stdin up to `1 MiB`, and strips `BASH_ENV`, `ENV`, `ZDOTDIR`, `CDPATH`, and `BASH_FUNC_*` before starting the real shell.

For file-mutating tools (`Write`, `Edit`, `write_file`, `edit_file`), `agent-gate` evaluates file paths and skips file body fields (`content`, `new_string`, `patch`, `diff`) for shell command rules. Writing documentation or tests that mention `rm -rf /` passes, while writing to `.env` or `agent-gate.yaml` is blocked. When a write targets persistent agent instruction or memory files (`CLAUDE.md`, `AGENTS.md`, `MEMORY.md`, `.cursorrules`, `.clinerules`, `~/.claude/`, `~/.codex/`), the proposed content is scanned for prompt injection and invisible Unicode smuggling (`ASI06`) and blocked if poisoned.

#### Cross-turn session taint (`ASI01` / `ASI02`)

Single-command rules cannot see a three-step attack where Turn 1 reads an untrusted web page, Turn 2 reads `.env`, and Turn 3 runs `curl` to send it out. `agent-gate` tracks file-locked TTL taint tags (`UNTRUSTED_INPUT`, `SENSITIVE_READ`) per `session_id` across tool calls:

![How cross-turn session taint stops multi-turn exfiltration](./assets/explainers/session-taint.jpg)

- **Single taint + outbound/exec sink** (`curl`, `wget`, `nc`, `git push`, `WebFetch`): escalates `allow` to `ask` (`session-taint`).
- **Lethal Trifecta** (`UNTRUSTED_INPUT` + `SENSITIVE_READ` + outbound/exec sink): blocks immediately (`session-taint-trifecta`).
- **Isolated local commands** (`cargo test`, `ls`, `git status`, `Write README.md`): unaffected with zero false positives.

---

### Category B: Protect MCP servers

Wrap every stdio MCP server across Claude Code, Claude Desktop, Cursor, Windsurf, Cline, VS Code, Gemini CLI, Zed, Codex CLI, and future JSON configs in one command:

```sh
agent-gate mcp-wrap
```

Zed uses `context_servers` in `~/.config/zed/settings.json` (JSONC). Codex CLI uses `mcp_servers` in `~/.codex/config.toml`. Run `agent-gate mcp-wrap --dry-run` to preview changes, or pass `--file PATH` to target one config. Each changed file is backed up beside the original with the suffix `.agent-gate.bak` before writing, and `--undo` removes the proxy while keeping comments and other settings intact. URL-only servers stay unchanged.

Or wrap a single server manually:

```sh
agent-gate mcp-proxy -- npx -y @modelcontextprotocol/server-filesystem /tmp
```

What `mcp-proxy` enforces on every stdio session:
- Inspects JSON-RPC 2.0 batch arrays element by element in both directions.
- Evaluates `tools/call` through the central security pipeline, including `self_protect`, `workspace_only` (Workspace Jail), and `circuit_breaker`.
- Returns JSON-RPC `-32000` for blocked calls without forwarding them to the MCP server.
- Rejects malformed JSON or lines over `4 MiB` with `-32600` (fail closed).
- Fingerprints `tools/list` definitions to flag mid-session rug pulls (`mcp-rug-pull`) and blocks high-severity prompt injection in `tools/list` and tool outputs in `enforce` mode.

#### Remote HTTP / Streamable-HTTP / SSE MCP proxy

For remote MCP servers accessed over HTTP or SSE instead of stdio, run `mcp-http-proxy` on loopback (`127.0.0.1` only) and point your MCP client at the local URL:

```sh
agent-gate mcp-http-proxy --upstream https://mcp.example.com/mcp --port 4319
```

`mcp-http-proxy` gates JSON-RPC `tools/call` through the same central policy engine (`-32000` on block), detects `tools/list` rug pulls (`mcp-rug-pull`), and inspects both JSON responses and chunked SSE streams for indirect prompt injection (`mcp-output-injection`).

#### Supply-chain lockfile (`agent-gate.lock`, `ASI04`)

Pin SHA-256 digests of MCP server commands, local binaries, canonical `tools/list` schemas, and skill/instruction files before trusting a workspace:

```sh
agent-gate lockfile update --probe          # pin workspace MCP configs, probed tools/list schemas, and skills
agent-gate lockfile update --global --probe # include global client configs (Claude, Cursor, Zed, Codex)
agent-gate lockfile verify --probe          # fail non-zero with a deterministic diff on any drift
```

When `agent-gate.lock` is present, `mcp-proxy` checks live `tools/list` responses against the pinned schema hashes at runtime and fails closed (`-32000`, `mcp-lockfile-drift`) in `enforce` mode if a server mutates its tool definitions.

---

### Category C: Isolate untrusted runs at the OS kernel

Hooks and shell wrappers cannot stop a process that invokes `/bin/sh` or `python3` directly. Use `agent-gate sandbox` to enforce kernel boundaries on macOS (`sandbox-exec`), Linux (`bwrap`), and Windows (AppContainer + Job Objects):

```sh
# Deny reads to ~/.ssh, ~/.aws, workspace .env/private keys, and bound writes to $PWD
agent-gate sandbox -- claude

# Also block outbound internet egress while keeping 127.0.0.1 reachable for local LLMs
agent-gate sandbox --no-net -- aider

# Allow outbound HTTP/HTTPS only to specified domains via ephemeral kernel egress bridge (macOS)
agent-gate sandbox --allow-host api.anthropic.com --allow-host "*.github.com" -- claude
```

Example result inside `sandbox --no-net` and `sandbox --allow-host`:

```text
$ agent-gate sandbox -- ls ~/.ssh
ls: /Users/dev/.ssh: Operation not permitted

$ agent-gate sandbox --no-net -- python3 -c "import socket; socket.create_connection(('1.1.1.1',443),2)"
PermissionError: [Errno 1] Operation not permitted

$ agent-gate sandbox --allow-host api.anthropic.com -- curl -sI https://evil.example
HTTP/1.1 403 Forbidden
```

With `--allow-host` on macOS, Seatbelt denies all direct outbound TCP, UDP, and DNS connections and permits only the ephemeral `127.0.0.1:<port>` bridge. Unlisted domains, direct IP literals, and DNS-rebinding answers pointing to private or link-local metadata IPs (`169.254.169.254`, RFC1918, loopback) are rejected fail-closed with `HTTP 403` and logged under rule `sandbox-egress`. On Linux (`bwrap --unshare-net`) and Windows (AppContainer loopback exemptions require administrator privileges), `--allow-host` fails closed with guidance to use `--no-net` or `run --proxy` with `traffic.allowed_hosts`.

![How OS sandbox egress and Secret Broker keep live API keys out of the agent](./assets/explainers/broker-egress.jpg)

Add extra read-denied directories in `agent-gate.yaml` under `sandbox.deny_read`, or default egress domains under `sandbox.allow_hosts`. Pass `--allow-write <DIR>` to grant write access to an extra path.

---

### Category D: Monitor live events, tokens, and outbound secret DLP

Open the 4-tab terminal monitor with zero background daemon overhead (`0 MB` when closed):

```sh
agent-gate tui
agent-gate tui --tab report   # open directly on [4] Report to preview OWASP impact & export
```

#### Guard tab (`[1] Guard`)

![Annotated Live Monitor Guard tab](assets/v2.3/tui-monitor-annotated.png)

1. **Mode, shields, and live counters:** Shows active mode (`ENFORCE` or `OBSERVE`), AST status, `self_protect`, block/ask/allow ratios, process RSS, and rule count.
2. **Per-agent telemetry and hook shields:** Lists active agents and models alongside hooked status for Claude Code, Cursor, Gemini CLI, Windsurf, and MCP Proxy.
3. **Live audit event stream:** Displays newest decisions first in UTC with agent, tool, action, matched rule, latency in milliseconds, and redacted command.
4. **Detail pane and shortcuts:** Shows full details for the selected row. Press `f` to filter by action, `a` to filter by agent, `A` to Quick-Allow the selected command (respects OS lock), `/` to search, `p` to pause, and `1`–`3` to switch tabs.

#### Tokens and background traffic tab (`[2] Tokens & Traffic`)

![Annotated Live Monitor Tokens and Traffic tab](assets/v2.3/tui-tokens-annotated.png)

1. **Rolling token summary and idle burn alert:** Tracks `1h`, `24h`, and `7d` token totals and highlights background calls (`[BG]`) made while no user activity occurred.
2. **Usage by agent or app:** Groups call counts, total tokens, and background call counts across CLI agents and local models.
3. **Per-request ledger:** Separates local session logs (`log`) from live proxy calls (`prx`), showing model, input/output tokens, `[BG]` flag, and endpoint path.
4. **Metadata-only request detail:** Displays provider, HTTP status, latency, and cache tokens. API keys and prompt bodies are never written to disk.

#### Report & Export tab (`[4] Report`)

Press `4` (or launch `agent-gate tui --tab report`) to inspect your live Security Posture Grade (`A`–`F`), SHA-256 audit chain status, OWASP Agentic Top 10 (`ASI01`–`ASI10`) bars, and prevented incidents without leaving the terminal. Press `w` to cycle windows (`7d`, `24h`, `1h`, `30d`, `all`), `f` or `←`/`→` to pick a format (`HTML`, `PDF`, `Markdown`, `SARIF`, `CSV`, `JSON`, `Text`), and `e` or `Enter` to export a redacted report file into the current directory (works even when `agent-gate.yaml` is OS-locked).

#### Outbound proxy DLP and token budgets

For one-command zero-daemon DLP and token tracking on a single agent run, use `--proxy` (binds an ephemeral loopback port `127.0.0.1:0`, injects `ANTHROPIC_BASE_URL` / `OPENAI_BASE_URL` / `GEMINI_BASE_URL`, and shuts down immediately when the agent exits):

```sh
agent-gate run --proxy -- claude
agent-gate run --proxy --upstream https://api.deepseek.com -- aider

# Strip live API keys from child env and inject them only in proxy for bound hosts (ASI03)
agent-gate run --broker -- claude
```

With `--broker` (or `broker.enabled: true` in `agent-gate.yaml`), the child process only sees ephemeral `AG_TOK_<32 hex>` dummy tokens in `ANTHROPIC_API_KEY`, `OPENAI_API_KEY`, `DEEPSEEK_API_KEY`, `OPENROUTER_API_KEY`, `GEMINI_API_KEY`, `GOOGLE_API_KEY`, `GITHUB_TOKEN`, `GH_TOKEN`, or custom `broker.bindings`. The local proxy swaps dummy tokens for the real key strictly when the upstream host matches the binding. Sending a dummy token to an unbound host or inside a request body fails closed with `HTTP 403 Forbidden` (`proxy-broker`) without leaking or logging the real credential.

Or run the loopback proxy manually (`127.0.0.1` only, no root CA needed):

```sh
agent-gate proxy --port 4318
```

Point your agent at the proxy (`ANTHROPIC_BASE_URL=http://127.0.0.1:4318` or `OPENAI_BASE_URL=http://127.0.0.1:4318/openai`):
- **Live secret in request body (`traffic.block_secrets: true`):** Blocked locally with `HTTP 403 Forbidden` (`agent_gate_dlp`).
- **Compressed request body (`Content-Encoding: gzip`):** Rejected with `HTTP 415 Unsupported Media Type` so compressed payloads cannot bypass DLP.
- **Unauthorized upstream host (`traffic.allowed_hosts`):** Blocked with `HTTP 403 Forbidden` (`proxy-egress`).
- **Token cap exceeded (`hourly_token_limit` / `daily_token_limit`):** Stopped with `HTTP 429 Too Many Requests`.

Export guard and token summaries at any time:

```sh
agent-gate report --window 24h --format text   # also supports json and csv
```

---

### Category E: Scan cloned repos and verify audit integrity

Inspect any cloned repository before opening an AI agent in it (catches `.claude/settings.json` hooks, `*_BASE_URL` hijacks, `.mcp.json` unpinned `npx`/`uvx`, VS Code `folderOpen` tasks, npm install scripts, `.git/hooks`, and `./agent-gate.yaml` downgrade traps):

```sh
agent-gate scan-repo /path/to/repo
```

Scan all installed skills and MCP configs across your machine:

```sh
agent-gate scan-installed
```

Verify the SHA-256 hash chain in `audit.jsonl` (catches edited lines, deleted lines, reordered entries, and head truncation):

```sh
agent-gate audit-verify
```

To block tool execution whenever `audit.jsonl` cannot be written, set `audit.fail_closed: true` in `agent-gate.yaml`.

Export formal security audit reports with OWASP Agentic Top 10 (`ASI01`–`ASI10`) prevented impact analysis, Posture Grade (`A`–`F`), AIBOM, and audit chain root SHA-256:

```sh
agent-gate report --format html --window 7d -o security-report.html
agent-gate report --format md --window 7d -o security-report.md
agent-gate report --format sarif --window 24h -o agent-gate.sarif
agent-gate report --pdf security-report.pdf   # uses an installed system Chromium/Chrome/Edge
```

Every dynamic value in HTML output is redacted and HTML-escaped under `Content-Security-Policy: script-src 'none'`.

![agent-gate v2.1.2 formal HTML audit report preview](./assets/report-preview.png)

---

### Category F: Remote approvals and webhook alerts

For generic hooks, `mcp-proxy`, or `shell` where no in-chat prompt exists, configure Telegram out-of-band approval:

1. Create a bot with `@BotFather` and note your `chat_id` (and optional `allowed_user_ids`).
2. Export the token in your shell (never write tokens in `agent-gate.yaml`):
   ```sh
   export TELEGRAM_BOT_TOKEN="<your-bot-token>"
   ```
3. Add `approval.telegram` to your policy and validate with `agent-gate check`.

Each request binds a 64-bit OS-entropy nonce, `chat_id`, `allowed_user_ids`, and the sent `message_id`. Any mismatch, error, or timeout fails closed.

For best-effort decision alerts (`generic`, `slack`, or `discord`), export `AGENT_GATE_WEBHOOK_URL` and enable `alerts.webhook`. Commands are redacted before sending, and webhook URLs are scrubbed from stderr on delivery errors.

---

## 4. Command and policy reference

### CLI commands (33 subcommands)

| Group | Command | Purpose |
| --- | --- | --- |
| **Setup & Policy** | `setup`, `unhook`, `init`, `mode`, `autonomy`, `allow`, `check`, `eval`, `show-config`, `env` | Discover agents, manage packs (`default`/`strict`/`paranoid`), switch 4-tier Autonomy Dial (`l0`-`l3`), prepend quick-allow rules, validate YAML/regex/shadowing, and dry-run commands |
| **Enforcement** | `hook`, `mcp-proxy`, `mcp-http-proxy`, `mcp-wrap`, `wrap` (`run`), `shell`, `sandbox`, `shield` | Gate hooks (including cross-turn session taint and package install checks), wrap stdio & remote HTTP/SSE MCP servers, run vendor-agnostic Universal PATH Shield (`shield`), wrap `$SHELL`, and isolate processes in the OS kernel |
| **Hardening & Recovery** | `lock`, `unlock`, `lockfile`, `undo` | OS-level read-only lock (`chflags uchg` / `chmod 0444`), SHA-256 supply-chain lockfile (`agent-gate.lock`), and SHA-256 verified workspace snapshots & rollback (`undo save\|list\|restore`) |
| **Scanning & Packages** | `scan`, `scan-installed`, `scan-repo`, `check-pkg` | Detect prompt injection, invisible Unicode smuggling, live secrets, repo pre-trust/install-hook traps (`package.json`/`setup.py`/`build.rs`), and verify npm/PyPI/Cargo packages against typosquatting, OSV.dev malware/CVEs, and registry age |
| **Audit & Monitor** | `logs`, `audit-verify`, `doctor`, `report`, `proxy`, `tui`, `status` | Inspect logs, verify SHA-256 chain, run 8-point AIBOM audit, proxy/DLP traffic, and open Live Monitor |

### AST expansion and argument normalization

In **all builds** (with or without `--features ast`), `agent-gate` normalizes parsed `rm` and `git` arguments. Flag permutations (`rm -fr /`, `rm -r -f /`, `rm --recursive --force /`, `rm -rf $HOME`) and global git flags (`git -C <dir> push --force`) match policy rules while safe commands (`rm file.txt`, `rm -rf ./build`, `git -C <dir> status`) pass.

With `--features ast`, `tree-sitter-bash` also extracts:
- Pipeline stages (`curl ... | sh`) and command/process substitutions (`$(...)`, `<(...)`)
- Shell heredocs (`bash <<'EOF' ... EOF`)
- Nested shells (`/bin/bash -x -c '...'`, `sh -c -- '...'`, `bash -c $'...'`)
- Launcher prefixes (`sudo`, `env`, `env -S`, `command`, `exec`, `nohup`, `time`, `timeout`, `nice`, `stdbuf`, `builtin`, `xargs`)
- Quote/hex obfuscation (`r'm' -fr /`, `$'r\x6d' -rf /`) and `eval` payloads

Test any command with `agent-gate eval "<command>"`, or run the public bypass and false-positive corpus:

```sh
cargo test --test corpus
cargo test --features ast --test corpus --test redteam
```

<details>
<summary>Sample policy schema (<code>agent-gate.yaml</code>, schema v1)</summary>

Resolution order: `--policy <file>` -> `AGENT_GATE_POLICY` -> `./agent-gate.yaml` -> `~/.config/agent-gate.yaml`.

```yaml
version: 1
# extends: ~/.config/agent-gate.yaml
mode: enforce                     # observe | enforce
autonomy: l2                      # l0 (read-only) | l1 (supervised) | l2 (guarded) | l3 (autonomous)
self_protect: true
workspace_only: false
circuit_breaker:
  max_repeats: 5
  window_secs: 60

command_path: tool_input.command
extra_paths:
  - tool_input.file_path
  - tool_input.path
  - tool_input.url
auto_extract: true
format: auto                      # auto | claude | cursor | gemini | generic

audit:
  path: ~/.local/share/agent-gate/audit.jsonl
  max_days: 30
  max_mb: 20
  fail_closed: false              # set true to block if audit.jsonl cannot be written

traffic:
  path: ~/.local/share/agent-gate/traffic.jsonl
  max_days: 14
  max_mb: 20
  idle_mins: 5
  hourly_token_limit: 0
  daily_token_limit: 0
  hourly_usd_limit: 0.0           # hard 1h USD spend cap (HTTP 429)
  daily_usd_limit: 0.0            # hard 24h USD spend cap (HTTP 429)
  block_secrets: true
  # allowed_hosts: [api.anthropic.com, "*.openai.com", 127.0.0.1]

# sandbox:
#   deny_read:
#     - ~/Documents/keys
#   allow_hosts:
#     - api.anthropic.com
#
# broker:
#   enabled: true
#   bindings:
#     - env: MY_INTERNAL_TOKEN
#       allowed_hosts: [api.internal.example]

rules:
  - name: block-destructive-rm
    pattern: '(?i)\brm\s+-[a-z]*(r[a-z]*f|f[a-z]*r)[a-z]*\s+(/|\*|~|\$HOME|\$\{HOME\})'
    action: block
    reason: destructive recursive delete of a broad path
```

</details>

### Exit codes and error responses

| Channel | Code | Meaning |
| --- | --- | --- |
| `hook` / `shell` / `eval` | `0` | Allowed (or native JSON decision emitted for Claude/Cursor/Gemini) |
| `hook` / `shell` / `eval` | `2` | Blocked, unapproved `ask`, or fail-closed policy/JSON/audit error |
| `scan` / `scan-repo` / `doctor` / `audit-verify` / `lockfile verify` | `1` | Security finding, failed health check, broken hash chain, or lockfile drift |
| `mcp-proxy` / `mcp-http-proxy` | `-32000` / `-32600` | Blocked `tools/call`, lockfile drift, or injection (`-32000`); malformed/oversized JSON-RPC (`-32600`) |
| `proxy` / `sandbox --allow-host` | `403` / `415` / `429` | Secret DLP, broker host mismatch, or disallowed host (`403`); compressed body (`415`); token budget cap (`429`) |

---

## 5. Troubleshooting and uninstall

<details>
<summary>Common issues and fixes</summary>

- **`agent-gate: command not found`:** Add `export PATH="$HOME/.local/bin:$PATH"` to `~/.zshrc` and restart your shell.
- **Cannot edit `agent-gate.yaml` (`Permission denied`):** Your policy is OS-locked. Run `agent-gate unlock --all`, edit the file, verify with `agent-gate check`, then run `agent-gate lock --all`.
- **`doctor --bom` reports `skills-scan` FAIL:** Run `agent-gate scan-installed` to inspect the reported file and line number.
- **`proxy` returns HTTP `415`:** The client sent a compressed request body (`Content-Encoding: gzip`) while `traffic.block_secrets: true` is active. Disable request compression on the client or inspect uncompressed payloads.
- **`audit-verify` reports `FAILED`:** A line in `audit.jsonl` was edited, deleted, or truncated. Archive the file for inspection before letting `agent-gate` start a fresh hash chain from `genesis`.

</details>

<details>
<summary>Clean uninstall</summary>

```sh
agent-gate unlock --all
agent-gate unhook
agent-gate mcp-wrap --undo
rm -f ~/.local/bin/agent-gate
```

Backup copies of modified agent configs are saved next to each original file with the `.agent-gate.bak` suffix.

</details>

---

## 6. Known limits

- `hook` and `wrap` operate at the policy layer. Pair them with `agent-gate sandbox` when running untrusted code that may invoke `/bin/sh` or `python3` directly.
- Bash AST expansion does not evaluate runtime `$VAR` values or PowerShell syntax.
- Desktop apps with hardcoded API endpoints and certificate pinning bypass `agent-gate proxy` (token visibility relies on local session logs).
- Local hash-chain verification detects edits, deletions, reordering, and head truncation in `audit.jsonl`, not full deletion and regeneration by a process with host filesystem write access. See [SECURITY.md](SECURITY.md) for the full threat model.
