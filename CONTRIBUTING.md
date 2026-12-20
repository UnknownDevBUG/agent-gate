# Contributing

This project stays a single binary with no daemon and fails closed. A change that adds a
heavy dependency, adds a network call, or changes default behaviour needs a reason in the
PR.

## Setup

```sh
git clone https://github.com/UnknownDevBUG/agent-gate && cd agent-gate
cargo build
cargo test
./scripts/verify.sh --strict
```

`verify.sh` runs clippy with `-D warnings` and the test suite. A clippy warning fails it.

## Optional feature

```sh
cargo test --features ast
```

`ast` builds tree-sitter-bash and needs a C compiler. CI runs it on Linux only. Changes to
`src/ast.rs` or `src/approval.rs` must be tested with the feature on.

## Pull requests

- One thing per PR. Commit messages in English or Thai, but say why.
- `./scripts/verify.sh` must pass.
- New logic with a branch, loop or parser needs a test.
- No secrets in logs. No `unwrap()` on outside input. Redact a command before it leaves the
  machine or goes into the audit log.
- Changing the policy schema or a default means updating `agent-gate.example.yaml`,
  `README.md` and `CHANGELOG.md` in the same PR.
- Do not commit `.env`, tokens, real audit logs or build output.

## Layout

| File | Purpose |
| --- | --- |
| `src/main.rs` | CLI (clap), `hook`, `check`, `eval`, `init`, `logs`, `show-config` |
| `src/config.rs` | YAML policy schema, loader, and `extends:` inheritance |
| `src/connectors.rs` | data-driven `setup`, `unhook`, `mode`, `status`, `env` + custom connectors + hook audit |
| `src/doctor.rs` | machine-wide guardrail health audit and Agent Bill of Materials (`doctor --bom`) |
| `src/mcp_wrap.rs` | universal `mcpServers` auto-discovery and `mcp-wrap` / `--undo` |
| `src/packs.rs` | built-in policy packs (`default`, `strict`, `paranoid`) |
| `src/policy.rs` | `CompiledPolicy`, `rule.tool` filter, `self_protect`, workspace jail, circuit breaker |
| `src/protocol.rs` | universal PreToolUse & PostToolUse payload extraction and native formatting |
| `src/alerts.rs` | best-effort webhook alerts (`generic`, `slack`, `discord`) |
| `src/lock.rs` | OS-level read-only / immutable policy lock (`lock` / `unlock`) |
| `src/mcp.rs` | MCP stdio proxy, argument extraction, `tools/list` rug-pull detection |
| `src/proxy.rs` | opt-in loopback reverse proxy (`agent-gate proxy`) with token budget caps |
| `src/report.rs` | redacted guard & token usage report exporter (`text`, `json`, `csv`) |
| `src/sandbox.rs` | OS-level sandbox runner (macOS Seatbelt / Linux `bwrap`) |
| `src/shell.rs` | `wrap` and `shell` shim |
| `src/ast.rs` | shell AST expansion and path normalization (`ast` feature) |
| `src/approval.rs` | Telegram approval, fails closed |
| `src/audit.rs` | hash-chained SHA-256 audit JSONL, verification, redaction, age + size pruning |
| `src/scan.rs` | pre-install scanner for `SKILL.md` and MCP configs |
| `src/traffic.rs` | traffic JSONL ledger, local session log reader, `[BG]` idle-burn summaries |
| `src/tui.rs` | Live Monitor event loop & Guard tab |
| `src/tui_views.rs` | Live Monitor Tokens & Traffic tab, Settings tab, and Help & About modal |

## Branch Protection & Review

- `main` is protected: external contributors cannot push directly to `main` and must open a Pull Request from a fork or feature branch.
- Every PR requires:
  - Passing CI checks (`verify`, `secrets` gitleaks scan, and 4-OS `build` matrix).
  - Review and approval from a code owner (see `.github/CODEOWNERS`, `@UnknownDevBUG`).
  - Completion of the PR checklist (`.github/pull_request_template.md`).
- Release tags (`v*`) are immutable via repository ruleset (`protect-release-tags`).
- PRs are merged via **Squash & Merge** only to keep `main` history linear.

## License & Attribution

A PR is accepted under the **Apache-2.0** license, matching [LICENSE](LICENSE) and [NOTICE](NOTICE).
Any fork or derivative redistribution must retain `LICENSE` and `NOTICE` per Apache-2.0 Section 4(d).
