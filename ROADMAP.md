# agent-gate Roadmap

Public roadmap for `agent-gate`, tracked live on the [GitHub Project Board](https://github.com/users/UnknownDevBUG/projects/9) and [Milestones](https://github.com/UnknownDevBUG/agent-gate/milestones).

## Guiding principles

Every release keeps the same core constraints:

- **Single native Rust binary (`0 MB` RAM and `0` open ports while idle):** any proxy or broker is ephemeral by default and exits with the agent.
- **Fail-closed security:** policy, parse, lock, and integrity errors never fall through to `allow`.
- **Backward compatible:** existing `version: 1` policies continue working across upgrades.
- **Corpus-verified:** every security control ships with reproducible bypass and zero-false-positive regression tests (`tests/corpus.rs`).
- **Opt-in heavy integrations:** optional databases, remote sinks, or ML classifiers stay behind Cargo feature flags or opt-in config.

---

## Shipped foundation

- **`v1.0.0` – `v1.2.0`:** Policy Schema v1, universal hooks, MCP stdio proxy, macOS/Linux OS kernel sandbox, outbound proxy DLP (`HTTP 403`), `scan-repo`, RustSec CVE CI gate.
- **`v1.3.0`:** Central policy evaluator across hooks/MCP/shell, MCP batch & workspace jail enforcement, kernel `--no-net` isolation, fail-closed kernel audit locking, gzip DLP rejection (`HTTP 415`).
- **`v1.4.1` (current):** Semantic `rm`/`git` flag normalization across all builds, heredoc AST expansion, `Write`/`Edit` body content isolation (0 false positives), Claude `WebFetch` hook, `audit.fail_closed`, Public Threat Model (`SECURITY.md`), and security corpus tests.

---

## Planned releases

### [v1.5.0](https://github.com/UnknownDevBUG/agent-gate/milestone/1) — Zero-Friction UX & Extended Ecosystem

| Issue | Priority | Scope |
| --- | --- | --- |
| [#17](https://github.com/UnknownDevBUG/agent-gate/issues/17) | P0 | `agent-gate run --proxy -- <agent>` — ephemeral loopback proxy (`127.0.0.1:0`) with automatic `*_BASE_URL` injection and clean teardown on exit |
| [#18](https://github.com/UnknownDevBUG/agent-gate/issues/18) | P0 | `agent-gate doctor --fix` — idempotent upgrade of IDE hook matchers, automatic wrapping of newly added stdio MCP servers, and policy pack checks |
| [#19](https://github.com/UnknownDevBUG/agent-gate/issues/19) | P1 | Quick-Allow (`agent-gate allow` + TUI action) — insert narrow `allow` rules safely while respecting OS-locked policies |
| [#20](https://github.com/UnknownDevBUG/agent-gate/issues/20) | P1 | Extended `mcp-wrap` discovery for Zed (`context_servers` JSONC) and Codex CLI (`config.toml`) |
| PR [#13](https://github.com/UnknownDevBUG/agent-gate/pull/13), [#14](https://github.com/UnknownDevBUG/agent-gate/pull/14) | P1 | Dependency and GitHub Actions maintenance (`tree-sitter` compatibility and SHA pins) |

### [v1.6.0](https://github.com/UnknownDevBUG/agent-gate/milestone/2) — Formal Security Reporting & Memory Guard

| Issue | Priority | Scope | OWASP Agentic |
| --- | --- | --- | --- |
| [#21](https://github.com/UnknownDevBUG/agent-gate/issues/21) | P1 | Formal security reports (`--format html\|md\|sarif`, opt-in `--pdf`): print-ready A4 HTML with inline SVG charts, Posture Grade (`A–F`), prevented blast-radius impact analysis, AIBOM, audit chain root SHA-256, strict HTML escaping, and CSP `script-src 'none'` | Governance & `ASI09` |
| [#22](https://github.com/UnknownDevBUG/agent-gate/issues/22) | P1 | Agent memory and instruction file poisoning guard (`CLAUDE.md`, `AGENTS.md`, `.cursorrules`, `.clinerules`, `MEMORY.md`, `~/.claude/`) | `ASI06` |

### [v2.0.0](https://github.com/UnknownDevBUG/agent-gate/milestone/3) — Zero-Trust Runtime Core

| Issue | Priority | Scope | OWASP Agentic |
| --- | --- | --- | --- |
| [#23](https://github.com/UnknownDevBUG/agent-gate/issues/23) | P0 | Domain-filtered sandbox egress bridge (`sandbox --allow-host`) — block direct IP/DNS at kernel level and route allowlisted domains through an ephemeral loopback `CONNECT` proxy | `ASI03` |
| [#24](https://github.com/UnknownDevBUG/agent-gate/issues/24) | P0 | Secret Broker & credential injection — agents receive ephemeral dummy tokens only; proxy injects real credentials exclusively to bound allowlisted hosts | `ASI03` |
| [#25](https://github.com/UnknownDevBUG/agent-gate/issues/25) | P1 | Cross-turn Session Taint Engine — track untrusted inputs and sensitive reads across turns and escalate subsequent exfiltration sinks | `ASI01`, `ASI02` |
| [#26](https://github.com/UnknownDevBUG/agent-gate/issues/26) | P1 | Supply-chain lockfile (`agent-gate.lock`) — pin SHA-256 hashes of MCP tool schemas, server commands, and installed skills; fail closed on drift | `ASI04` |
| [#27](https://github.com/UnknownDevBUG/agent-gate/issues/27) | P2 | Remote HTTP / Streamable-HTTP / SSE MCP proxy using the same central evaluator | `ASI02`, `ASI04` |

### [v2.1.0](https://github.com/UnknownDevBUG/agent-gate/milestone/4) — Safe Autonomy & Recovery

| Issue | Priority | Scope | OWASP Agentic |
| --- | --- | --- | --- |
| [#28](https://github.com/UnknownDevBUG/agent-gate/issues/28) | P2 | Autonomy Dial (`L0–L3`), hard USD cost circuit breaker, and lightweight copy-on-write `agent-gate undo` snapshots | `ASI08`, `ASI10` |
| [#29](https://github.com/UnknownDevBUG/agent-gate/issues/29) | P2 | Windows native kernel sandbox via AppContainer and Job Objects | `ASI03`, `ASI05` |

### [v3.0.0](https://github.com/UnknownDevBUG/agent-gate/milestone/5) — Team Governance & Multi-Agent Trust

| Issue | Priority | Scope | OWASP Agentic |
| --- | --- | --- | --- |
| [#30](https://github.com/UnknownDevBUG/agent-gate/issues/30) | P2 | Multi-agent privilege boundaries (`parent_session_id` capability attenuation), Ed25519 signed session receipts (OWASP/SOC 2/ISO 27001 mapping), opt-in external audit checkpoints, optional SQLite index, Discord interactive approval, opt-in external ML scorer hook, and macOS notarization | `ASI07` & Compliance |

---

## Contributing

Want to pick up an issue or propose a change? Check [CONTRIBUTING.md](CONTRIBUTING.md) and the `good first issue` / `help wanted` labels on [Issues](https://github.com/UnknownDevBUG/agent-gate/issues).
