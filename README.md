# agent-gate

Lightweight single-binary security gate for AI coding agents — a fail-closed hook,
policy engine, local audit log, and pre-install scanner in one Rust binary.

> Inspired by [DefenseClaw](https://github.com/cisco-ai-defense/defenseclaw) (Apache-2.0)
> with a clean-room, zero-daemon design. Not affiliated with Cisco.

**คู่มือการใช้งานฉบับเต็ม: [USAGE.md](USAGE.md)** (ติดตั้ง, policy schema, ทุกคำสั่ง,
integration กับ Claude Code / Cursor / MCP, Telegram approval, troubleshooting)

## สถานะ

- **Phase 1 (MVP skeleton)** — 2026-12-20: `hook`, `scan`, `logs`, `show-config`
- **Phase 2.1 (Claude Code native hook output)** — 2026-12-20: `format: auto|claude|generic`
  คืน `permissionDecision` (`ask`/`deny`) บน stdout + exit 0 ให้ Claude Code แสดงคำขออนุมัติในแชทของ agent
- **Phase 2.2 (`mcp-proxy`)** — 2026-12-20: `agent-gate mcp-proxy -- <cmd>` เป็น stdio JSON-RPC
  proxy ดัก `tools/call` ตรวจ policy; `block`/`ask` คืน JSON-RPC error โดยไม่ส่งต่อไปยัง MCP server
- **Phase 2.3 (`wrap` / `shell`)** — 2026-12-20: `agent-gate wrap -- <agent>` ตั้ง `SHELL`
  เป็น shim ที่ตรวจคำสั่งก่อน exec (best-effort, ไม่ใช่ security boundary)
- **Phase 2.5 (integration tests)** — 2026-12-20: `tests/cli.rs` 9 เคส (exit code/stdout/stderr)
- out-of-band approval (Telegram/Discord) + SQLite เลื่อนไป Phase 3 (Phase 3.2 ทำ Telegram แล้ว)
- **Phase 3 (`tui`)** — 2026-12-20: `agent-gate tui` ดู audit log ใน terminal (`ratatui`),
  keys `j`/`k` scroll, `r` reload, `q` quit
- **Phase 3.1 (shell AST)** — 2026-12-20: feature flag `ast` (`--features ast`) ใช้
  `tree-sitter-bash` สกัด pipeline / command substitution / `sh -c` / `eval` แล้วตรวจด้วย policy
  (default build ไม่เพิ่ม dependency)
- **Phase 3.2 (out-of-band approval)** — 2026-12-20: `ask` อนุมัติผ่าน Telegram Bot API
  (ปุ่ม Approve/Deny) แบบ zero-daemon — lock file + persisted offset, fail closed
- **CI build matrix** — `ubuntu-latest`, `macos-13` (Intel), `macos-14` (Apple Silicon), `windows-latest`
- build/clippy/tests ผ่านบน Rust 1.100.1 (aarch64-apple-darwin) — 30 tests (20 unit + 10 integration)

## ภาพรวม

ด่านตรวจระหว่าง AI coding agent กับเครื่องผู้ใช้:

- `agent-gate hook` — อ่าน JSON hook payload จาก `stdin` แล้วตัดสิน `allow` / `ask` / `block`
  ตาม `agent-gate.yaml`
- `agent-gate scan <path>` — สแกน `SKILL.md` หรือ config ก่อนติดตั้ง หา prompt injection / secret
- `agent-gate logs` — ดูประวัติการตัดสินใจจาก `audit.jsonl` (redact secret แล้ว)
- `agent-gate show-config` — แสดง policy ที่โหลดจริง
- `agent-gate mcp-proxy -- <cmd>` — ห่อ MCP server ผ่าน stdio (JSON-RPC) แล้วตรวจ `tools/call`
  ตาม policy; `ask` = block (fail closed) จนกว่าจะมี approval channel
- `agent-gate wrap -- <agent>` — รัน agent ด้วย `SHELL` ที่ชี้มาที่ `agent-gate shell`
  เพื่อตรวจคำสั่งที่ถูกเรียกผ่าน `$SHELL -c` (best-effort)
- `agent-gate tui` — เปิด terminal UI ดู audit log (scroll/reload)

## เริ่มใช้งาน

ต้องมี Rust stable (1.75+)

```sh
cargo build --release
cp agent-gate.example.yaml agent-gate.yaml
./target/release/agent-gate show-config
echo '{"tool_input":{"command":"rm -rf /"}}' | ./target/release/agent-gate hook
./target/release/agent-gate scan ./docs
./target/release/agent-gate logs
./target/release/agent-gate tui
```

Exit code ของ `hook` (โหมด `generic`): `0` = allow, `2` = block/ask (fail closed), error อื่น ๆ = block

โหมด `format: auto` (ค่าเริ่มต้น) — ถ้า payload มี `hook_event_name` + `tool_name` (Claude Code)
จะพิมพ์ JSON `{"hookSpecificOutput":{"hookEventName":...,"permissionDecision":"ask"|"deny",...}}`
บน stdout แล้ว exit `0` เพื่อให้ agent แสดงการอนุมัติในแชทของตัวเอง

### ต่อกับ MCP Server

ตั้ง MCP server config ของ agent ให้รันผ่าน `agent-gate mcp-proxy`:

```json
{
  "mcpServers": {
    "my-server": {
      "command": "agent-gate",
      "args": ["mcp-proxy", "--policy", "/path/agent-gate.yaml", "--", "node", "server.js"]
    }
  }
}
```

`tools/call` ถูก combine เป็น `<name> <arguments JSON>` แล้วตรวจกับ regex ของ policy

### ต่อกับ agent ที่เรียก shell เอง (best-effort)

```sh
agent-gate wrap -- claude
```

`wrap` เขียน shim ที่ `~/.local/share/agent-gate/shell-wrapper` แล้วตั้ง `SHELL` ให้ agent
คำสั่งที่วิ่งผ่าน `$SHELL -c` จะถูกตรวจก่อน exec — **ไม่ใช่ security boundary**
(agent ที่เรียก `/bin/sh` ตรง ๆ ยังข้ามได้)

### ต่อกับ Claude Code

```json
{
  "hooks": {
    "PreToolUse": [{
      "matcher": "Bash",
      "hooks": [{"type": "command", "command": "agent-gate hook --policy /path/agent-gate.yaml"}]
    }]
  }
}
```

### อนุมัติจากมือถือ (Telegram)

```yaml
approval:
  timeout_secs: 60
  telegram:
    token_env: TELEGRAM_BOT_TOKEN   # อ่าน token จาก env เท่านั้น
    chat_id: "123456789"
```

```sh
export TELEGRAM_BOT_TOKEN=...   # ห้ามเก็บในไฟล์ policy
```

- `ask` → ส่งข้อความพร้อมปุ่ม Approve / Deny; อนุมัติแล้วไปต่อ ปฏิเสธ = block
- **Fail closed**: ไม่มี token, HTTP error, มีคำขออื่นถือ lock อยู่, หรือหมดเวลา = block ทันที
- เก็บ lock + offset ที่ `~/.local/share/agent-gate/` (ไม่มี daemon, ไม่เปิด port)
- Claude Code ยังใช้ `permissionDecision: ask` (อนุมัติในแชทเอง) ไม่ยิง Telegram ซ้ำ

## Policy

ดูตัวอย่างที่ [`agent-gate.example.yaml`](agent-gate.example.yaml) — `mode: observe` บันทึกอย่างเดียว,
`mode: enforce` บล็อกจริง (ค่าเริ่มต้น) ไฟล์ policy ตั้งผ่าน `--policy` หรือ `AGENT_GATE_POLICY`

### คำสั่งซ่อนรูป (optional AST)

```sh
cargo build --release --features ast   # เพิ่ม tree-sitter-bash
```

เมื่อเปิด `ast` จะตรวจ command เดิม **บวกทุก sub-command** ที่ shell จะรันจริง
(`curl … | sh`, `echo $(rm -rf /)`, `bash -c "…"`, `eval "…"`) แล้วเลือกผลที่เข้มที่สุด
(`block` > `ask` > `allow`) ใช้กับ `hook`, `shell` และ `mcp-proxy`

default build ไม่มี dependency เสริม (binary ~2.6 MB); build `ast` ~4.0 MB ต้องมี C compiler
ข้อจำกัด: ยังไม่รู้จัก `$VAR` expansion, `python -c`, PowerShell

## ข้อจำกัด

- ไม่ใช่ sandbox — agent ที่ไม่เรียก hook, หรือเรียก `/bin/sh` ตรง ๆ (ไม่ผ่าน `wrap`) ข้ามได้
- ถ้า agent ถูกสั่งด้วย `--dangerously-skip-permissions` หรือปิด hook ใน config ระบบนี้ไม่รู้
- ยังไม่รู้จัก `$VAR` expansion, `python -c`, PowerShell obfuscation, `bash -x -c`
- AST เป็นการเดา syntax ไม่ได้รัน shell จริง — alias/function ที่ประกาศไว้ก่อนหน้าไม่รู้
- `approval.telegram` ส่ง command (redact แล้ว) + rule/reason ออกไปยัง Telegram

## เอกสารภายใน

เอกสารออกแบบ, ADR, threat model, runbook และเอกสารการดำเนินงาน เป็นเอกสารภายใน
ไม่ได้เผยแพร่ใน repo นี้ — สิ่งที่เผยแพร่คือโค้ด, README, CHANGELOG, CONTRIBUTING,
SECURITY และ policy ตัวอย่าง

## มีส่วนร่วม

ดู [`CONTRIBUTING.md`](CONTRIBUTING.md) และ [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md)
การปล่อยเวอร์ชัน: tag `vX.Y.Z` → `.github/workflows/release.yml` build 4 platforms + checksums

## Environment

- ไม่ต้องใช้ `.env` — ถ้ามีค่าที่เป็นความลับให้ใช้ `.env.example` เป็น placeholder

## ไฟล์ขนาดใหญ่

- ไม่มีใน MVP — audit log เก็บที่ `~/.local/share/agent-gate/audit.jsonl` (นอก repo)

## License

Apache-2.0 — ดู [`LICENSE`](LICENSE)
