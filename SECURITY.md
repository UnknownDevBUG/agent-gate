# Security Policy

## Supported versions

| Version | Supported |
| --- | --- |
| `main` (latest) | Yes |
| Older release tags | Best effort (no backported security fixes) |

## Reporting a vulnerability

If you discover a security issue in `agent-gate`:

1. **Do not open a public issue, pull request, or social post.** `agent-gate` sits directly
   in the execution path of developer machines running AI agents.
2. Report privately using **GitHub Private Vulnerability Reporting**:
   open the **Security** tab on this repository and click **Report a vulnerability**.
3. Include the vulnerability class, minimal reproduction steps (never include real tokens,
   keys, or production logs), and the expected security impact.
4. Keep details confidential until a fix is released (standard 90-day coordinated disclosure).

### Response timeline

- **Acknowledgement:** within 48 hours
- **Critical / High:** patch and release target within 7 days
- **Medium:** patch target within 30 days
- **Low:** addressed in the next regular release

## Scope

### In-scope vulnerabilities

- **Policy bypass:** a command that should trigger `block` or `ask` passes as `allow`
  (including bash AST bypasses when built with `--features ast`).
- **Fail open:** an error condition (missing policy, malformed JSON, invalid regex,
  approval error, busy lock, or timeout) resolves to `allow` instead of blocking.
- **Secret leak:** bot tokens, webhook URLs, or credentials leak into `audit.jsonl`,
  stderr, Telegram approval messages, or webhook alerts.
- **Approval spoofing or replay:** an out-of-band approval succeeds from a mismatched
  `chat_id`, an unlisted user when `allowed_user_ids` is configured, or a replayed callback.
- **Parser crash / DoS:** untrusted hook JSON, MCP JSON-RPC payloads, or shell input
  panics `agent-gate` or causes unbounded resource use.

### Out-of-scope (known architectural limits)

`agent-gate` is defense-in-depth, not a single omnipotent security boundary. The following are
documented architectural limits rather than vulnerabilities:

- Agents that bypass hooks or invoke `/bin/sh` directly instead of `$SHELL` (mitigate by wrapping
  the agent inside `agent-gate sandbox`)
- Arbitrary runtime `$VAR` indirection or full-language AST analysis of Python/Node/Ruby/PowerShell
  scripts beyond heuristic patterns (mitigate with `agent-gate sandbox` + `agent-gate proxy` DLP)
- Local users or processes that already have write permissions to an unlocked `agent-gate.yaml`
  or `audit.jsonl` (mitigate with `agent-gate lock --all`)
- Full deletion and regeneration of `audit.jsonl` from `genesis` by a process with host filesystem
  write access (local hash-chain verification proves tampering, deletion, reordering, and head
  truncation of an existing log, not external immutability)
- Kernel single-port `--allow-host` egress bridging on Linux and Windows (`--allow-host` requires macOS Seatbelt; on Linux `bwrap --unshare-net` isolates loopback, and on Windows AppContainer loopback exemptions require administrator privileges, so both fail closed and direct users to `--no-net` or `run --proxy` with `traffic.allowed_hosts`)

## Public threat model

### Trust boundaries

- **Untrusted:** AI model output, tool arguments, hook JSON payloads, MCP server `tools/list`
  descriptions and tool responses, untrusted repositories (`scan-repo`), installed skills
  (`scan-installed`), and shell scripts executed by agents.
- **Trusted:** The user's policy file (`agent-gate.yaml`, optionally OS-locked via
  `agent-gate lock`), environment secrets (`TELEGRAM_BOT_TOKEN`, `AGENT_GATE_WEBHOOK_URL`), and
  the host OS kernel enforcing `sandbox-exec` / `bwrap` / Windows AppContainer + Job Objects.

### What `agent-gate` protects against

| Layer | Threats mitigated |
| --- | --- |
| **Central Policy Engine + Argument Normalization** | Destructive shell commands (including flag permutations such as `rm -fr /`, `rm -r -f /`, `rm --recursive --force /`, `rm -rf $HOME`), git global-flag bypasses (`git -C <dir> push`), secret file access (`.env`, SSH/cloud keys), persistence edits, and runaway loops (`circuit_breaker`). |
| **Shell AST Expansion (`--features ast`) & Shell Shim** | Pipelines, command substitution, `sh -c --`, `env -S`, launcher wrappers (`sudo`, `timeout`, `nice`, `stdbuf`, `xargs`), quote/hex obfuscation (`r'm'`, `$'r\x6d'`), shell heredocs (`bash <<'EOF'`), `$SHELL <script.sh>`, piped `$SHELL -s`, and `BASH_ENV`/`ENV` startup injection. |
| **Universal PATH Shield (`shield`)** | Vendor-agnostic interception across any CLI/IDE AI agent via multi-call `argv[0]` symlinks and zero-spawn native parent process-tree attribution (`libSystem`/`/proc`), keeping human terminal commands on a fast `exec()` path while gating AI tool calls through the central pipeline (pair with `sandbox` to block direct absolute-path or raw-syscall bypasses). |
| **Workspace Jail, Self-Protection & Memory Guard (`ASI06`)** | Agent attempts to modify policy/hooks/audit logs or approval state (`approval-leases.json`, `pending/`), write/edit outside the workspace via path traversal or symlinks (`workspace_only`, CVE-2026-25724 class), or inject prompt instructions / invisible Unicode smuggling into persistent agent instruction and memory files (`CLAUDE.md`, `AGENTS.md`, `MEMORY.md`, `.cursorrules`, `.clinerules`, `~/.claude/`, `~/.codex/`), enforced uniformly across Hooks and MCP. |
| **Live In-TUI & Local Desktop Approvals** | Serialized (`KernelFileLock`) approval queue (`pending/`, `0700`/`0600`) and native OS dialog (`/usr/bin/osascript` via `argv`, control-char sanitized) with SHA-256 bound temporary leases (`approval-leases.json`, symlink-rejected) and panic-safe human-TTY `RelockGuard`. Non-TTY, SSH/CI headless, and AI callers fail closed. |
| **Formal Security Audit Reports (`report`)** | Redacts every rendered command/field via `audit::redact`, escapes all dynamic HTML values against XSS, enforces `Content-Security-Policy: script-src 'none'` with zero external CDN requests, and embeds the SHA-256 audit chain root. |
| **Cross-Turn Session Taint (`taint`)** | Multi-turn Lethal Trifecta chains (`ASI01`/`ASI02`): tracks file-locked TTL tags (`UNTRUSTED_INPUT`, `SENSITIVE_READ`) per `session_id` and escalates subsequent outbound/exec sinks (`ask` on single taint, `block` when both tags combine) while leaving isolated benign commands untouched. |
| **MCP Stdio & Remote HTTP/SSE Proxy + Supply-Chain Lockfile (`mcp-proxy`, `mcp-http-proxy`, `lockfile`)** | Malicious `tools/call` requests, JSON-RPC 2.0 batch smuggling (both client→server and server→client), malformed/oversized frames, `tools/list` prompt-injection, mid-session rug pulls, Streamable-HTTP/SSE output prompt injection, and silent MCP schema or skill mutations (`agent-gate.lock`, `ASI04`: runtime `tools/list` drift fails closed in `enforce` mode). |
| **OS Kernel Sandbox (`sandbox`)** | Direct filesystem reads of `~/.ssh`, `~/.aws`, workspace `.env`/private keys (even from `python3`/`cargo test`), writes outside the workspace, policy tampering, runaway child trees (Windows Job Objects `KILL_ON_JOB_CLOSE` + UI restrictions), offline isolation (`--no-net` across macOS `sandbox-exec`, Linux `bwrap`, and Windows AppContainer), and domain-filtered kernel egress (`--allow-host` on macOS: blocks direct TCP/DNS, unlisted domains, and SSRF/DNS-rebinding to private or metadata IPs). |
| **Local Reverse Proxy & Secret Broker (`proxy`, `run --broker`)** | Outbound API secret exfiltration (HTTP `403` DLP + HTTP `415` on compressed bodies), unauthorized upstream hosts (`allowed_hosts`), silent background token burn, and child-process credential theft (`--broker`, `ASI03`: child sees only `AG_TOK_*` dummy tokens; real keys live in memory only and inject strictly on bound hosts). |
| **Tamper-Evident Audit (`audit.jsonl`)** | Concurrent write corruption (OS kernel locking), mid-file tampering, line deletion/reordering, and head truncation (`audit-verify`), plus optional `audit.fail_closed: true` to block execution if logging fails. |
| **Pre-Trust & Post-Tool Scanners** | Repository Settings-as-Code traps (`scan-repo`, CVE-2025-59536 class), poisoned skills (`scan-installed`), and indirect prompt injection / invisible Unicode smuggling in `PostToolUse` outputs. |

### Reproducible verification

The public bypass and false-positive test suite lives in `tests/corpus.rs` and `tests/redteam.rs`
and runs on every push and pull request in CI:

```sh
cargo test --test corpus
cargo test --features ast --test corpus --test redteam
```

## Security controls & monitoring

- **Secrets handling:** Telegram bot tokens and webhook URLs are read only from environment
  variables and never stored in `agent-gate.yaml`. Error messages scrub configured tokens
  and webhook URLs before printing.
- **ReDoS resistance:** policy rules and scanners use Rust's `regex` crate (linear-time
  matching with no backtracking).
- **Supply chain & release integrity:** dependencies are pinned in `Cargo.lock`, CI builds
  with `--locked`, and release binaries ship with `SHA256SUMS.txt` plus GitHub build
  provenance attestations (`gh attestation verify`).
- **Automated alerts:** this repository runs **`rustsec/audit-check` (RustSec / CVE gate)** in CI
  on every push, PR, and weekly schedule, alongside **Dependabot alerts and security updates**,
  **GitHub secret scanning + push protection**, **malware alerts**, and **gitleaks** in CI.

## Contributor security checklist

- Validate all external input (hook JSON, policy YAML, MCP JSON-RPC) without `unwrap()`.
- Redact user/command strings via `audit::redact` before logging or network transmission.
- Keep every policy engine error path **fail closed**.
- Add a regression test proving any fixed bypass or leak is blocked.
- Avoid adding native TLS/OpenSSL or unnecessary runtime dependencies.

## License policy

- **Project license:** [Apache-2.0](LICENSE)
- **Dependencies:** direct and optional crates must use permissive licenses compatible with
  Apache-2.0 (MIT, Apache-2.0, BSD, ISC). See `Cargo.lock` for the pinned dependency set.
