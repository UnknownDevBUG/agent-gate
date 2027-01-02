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

| Release | Highlights |
| --- | --- |
| `v2.3.0` (current) | Package Supply-Chain Guard (`ASI04`): `agent-gate check-pkg` and `supply_chain:` guard catching offline typosquatting/slopsquatting and direct URL/git installs across npm, PyPI, and Cargo, opt-in live OSV.dev malware/CVE and registry age/404 checks, package-manager PATH Shield shims (`npm`/`npx`/`pnpm`/`yarn`/`pip`/`uv`/`uvx`/`cargo`/`brew`), `strict` pack ephemeral exec rule (`npx -y`/`uvx`/`bunx`), and `scan-repo` lifecycle/build-hook checks (`package.json`, `setup.py`, `pyproject.toml`, `build.rs`). |
| `v2.2.1` | Clean-code modularization and zero-legacy LOC enforcement: split all remaining monolithic source modules into focused domain submodules (`100%` of non-test Rust files `<= 500` LOC and `100%` of production functions `<= 120` LOC) with zero legacy exceptions in CI. |
| `v2.2.0` | Windows Native Kernel Sandbox ([#29](https://github.com/UnknownDevBUG/agent-gate/issues/29)): transient AppContainer profiles (Low-Box SID), `PROTECTED_DACL_SECURITY_INFORMATION` sealed DACLs for workspace `.env`/keys and policy/hook files with verbatim RAII restoration, Job Objects (`KILL_ON_JOB_CLOSE`, no breakaway, UI restrictions), zero-capability `--no-net` network blocking, and real `windows-latest` CI isolation tests. |
| `v2.1.2` | macOS foreground approval popup (`activate` + Ping alert), PATH Shield self-hook exemption, `doctor` PATH binary-shadow check, `version-check.py` UC/README config guards, and synced `README.md` / Use Case docs. |
| `v2.1.1` | Linux `clippy -D warnings` patch on top of `v2.1.0` (`#[cfg(any(target_os = "macos", test))]` on `parse_dialog_choice`), keeping all 4-OS CI & release builds green. |
| `v2.1.0` | Safe Autonomy & Zero-Friction Approval: 4-tier Autonomy Dial (`L0`–`L3`), hard USD cost cap (`HTTP 429`), SHA-256 `agent-gate undo` workspace snapshots & rollback ([#28](https://github.com/UnknownDevBUG/agent-gate/issues/28)), live in-TUI approval queue (`y`/`t`/`n`, SSH-compatible), native desktop dialog + 15m temporary leases, panic-safe one-step human auto-relock, and one-command `agent-gate setup --all`. |
| `v2.0.1` | Universal PATH Shield (`agent-gate shield`, behavioral `auto`/`non-tty`/`all`, `python`/`node`/`osascript` shims), native Antigravity & Codex hooks, interactive TUI `[4] Report` tab, Structural Discovery scanner (`src/scan/`), `sha2`/`httparse`/`catalog` consolidation, read-only git polling circuit-breaker precision, high-precision prompt-injection/Unicode rules, Unix `SIGPIPE` handling, and CI anti-AI-slop & function-length guards. |
| `v2.0.0` | Zero-Trust Runtime Core: domain-filtered sandbox egress bridge (`sandbox --allow-host`, [#23](https://github.com/UnknownDevBUG/agent-gate/issues/23)), Secret Broker (`run --broker`, [#24](https://github.com/UnknownDevBUG/agent-gate/issues/24)), Cross-Turn Session Taint ([#25](https://github.com/UnknownDevBUG/agent-gate/issues/25)), `agent-gate.lock` supply-chain lockfile ([#26](https://github.com/UnknownDevBUG/agent-gate/issues/26)), remote HTTP/SSE MCP proxy (`mcp-http-proxy`, [#27](https://github.com/UnknownDevBUG/agent-gate/issues/27)), O(1) reverse-seek `audit::tail`, and auto-synced README/radar pipeline. |
| `v1.6.0` - `v1.6.1` | Print-ready HTML/PDF (Booktabs), Markdown, and SARIF 2.1.0 security reports with OWASP `ASI01`–`ASI10` impact and Posture Grade (`A`–`F`) ([#21](https://github.com/UnknownDevBUG/agent-gate/issues/21)), agent memory/instruction poisoning guard (`ASI06`, [#22](https://github.com/UnknownDevBUG/agent-gate/issues/22)), and comment-preserving Zed JSONC / Codex TOML wrapping ([#31](https://github.com/UnknownDevBUG/agent-gate/pull/31)). |
| `v1.5.0` | Ephemeral `run --proxy` ([#17](https://github.com/UnknownDevBUG/agent-gate/issues/17)), idempotent lock-safe `doctor --fix` ([#18](https://github.com/UnknownDevBUG/agent-gate/issues/18)), Quick-Allow CLI & TUI `A` ([#19](https://github.com/UnknownDevBUG/agent-gate/issues/19)), Zed JSONC & Codex TOML `mcp-wrap` ([#20](https://github.com/UnknownDevBUG/agent-gate/issues/20)), and `tree-sitter 0.27.3`. |
| `v1.4.1` | Semantic `rm`/`git` normalization across all builds, heredoc AST expansion, `Write`/`Edit` body content isolation (0 FP), Claude `WebFetch` hook, `audit.fail_closed`, Public Threat Model (`SECURITY.md`), and security corpus tests. |
| `v1.3.0` | Central evaluator across hooks/MCP/shell, MCP batch and workspace jail enforcement, kernel `--no-net` isolation, fail-closed kernel audit locking, and gzip DLP rejection (`HTTP 415`). |
| `v1.0.0` - `v1.2.0` | Policy Schema v1, universal hooks, MCP stdio proxy, macOS/Linux OS kernel sandbox, outbound proxy DLP (`HTTP 403`), `scan-repo`, and RustSec CVE CI gate. |

---

## Planned releases

### [v3.0.0](https://github.com/UnknownDevBUG/agent-gate/milestone/7): Team Governance and Multi-Agent Trust

| Issue | Priority | Scope | OWASP Agentic |
| --- | --- | --- | --- |
| [#30](https://github.com/UnknownDevBUG/agent-gate/issues/30) | P2 | Multi-agent privilege boundaries (`parent_session_id` capability attenuation), Ed25519 signed session receipts (OWASP, SOC 2, and ISO 27001 mapping), opt-in external audit checkpoints, optional SQLite index, Discord interactive approval, opt-in external ML scorer hook, and macOS notarization | `ASI07` & Compliance |

---

## Contributing

Want to pick up an issue or propose a change? Check [CONTRIBUTING.md](CONTRIBUTING.md) and the `good first issue` or `help wanted` labels on [Issues](https://github.com/UnknownDevBUG/agent-gate/issues).
