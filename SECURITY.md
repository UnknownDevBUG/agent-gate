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

- **Policy bypass** — a command that should trigger `block` or `ask` passes as `allow`
  (including bash AST bypasses when built with `--features ast`).
- **Fail open** — an error condition (missing policy, malformed JSON, invalid regex,
  approval error, busy lock, or timeout) resolves to `allow` instead of blocking.
- **Secret leak** — bot tokens, webhook URLs, or credentials leak into `audit.jsonl`,
  stderr, Telegram approval messages, or webhook alerts.
- **Approval spoofing or replay** — an out-of-band approval succeeds from a mismatched
  `chat_id`, an unlisted user when `allowed_user_ids` is configured, or a replayed callback.
- **Parser crash / DoS** — untrusted hook JSON, MCP JSON-RPC payloads, or shell input
  panics `agent-gate` or causes unbounded resource use.

### Out-of-scope (known architectural limits)

As documented in [README.md](README.md), `agent-gate` is defense-in-depth and not a kernel
sandbox. The following are known limits rather than vulnerabilities:

- Agents that bypass hooks or invoke `/bin/sh` directly instead of `$SHELL`
- Runtime `$VAR` expansion, `python -c`, or PowerShell obfuscation not parsed by bash AST
- Local users or processes that already have write access to `agent-gate.yaml`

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
