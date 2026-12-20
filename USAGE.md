# คู่มือการใช้งาน — agent-gate

`agent-gate` เป็นด่านตรวจความปลอดภัยระหว่าง AI coding agent กับเครื่องของคุณ
รับ hook payload → ตัดสิน `allow` / `ask` / `block` ตาม policy → บันทึก audit

ออกแบบให้ **fail closed**: อะไรที่ผิดพลาด ตัดสินไม่ได้ หรือหมดเวลา = **บล็อก**

## สารบัญ

1. [ติดตั้ง](#1-ติดตั้ง)
2. [เริ่มใช้ใน 5 นาที](#2-เริ่มใช้ใน-5-นาที)
3. [ไฟล์ policy](#3-ไฟล์-policy)
4. [คำสั่งทั้งหมด](#4-คำสั่งทั้งหมด)
5. [ต่อกับ AI agent](#5-ต่อกับ-ai-agent)
6. [อนุมัติจากมือถือ (Telegram)](#6-อนุมัติจากมือถือ-telegram)
7. [จับคำสั่งซ่อนรูป (AST)](#7-จับคำสั่งซ่อนรูป-ast)
8. [Audit log และความเป็นส่วนตัว](#8-audit-log-และความเป็นส่วนตัว)
9. [แก้ปัญหา](#9-แก้ปัญหา)
10. [ข้อจำกัด](#10-ข้อจำกัด)

## 1. ติดตั้ง

**วิธีที่แนะนำ** — ดาวน์โหลด binary จากหน้า Releases (macOS Intel/Apple Silicon, Linux, Windows)
แล้ววางใน `PATH`:

```sh
install -m 0755 agent-gate-v0.1.0-aarch64-apple-darwin ~/.local/bin/agent-gate
agent-gate --version
```

**จาก source** (ต้องมี Rust stable 1.75+):

```sh
cargo install --path . --locked                  # binary เบา ไม่มี dependency เสริม
cargo install --path . --locked --features ast   # เพิ่มการจับคำสั่งซ่อนรูป (ต้องมี C compiler)
```

## 2. เริ่มใช้ใน 5 นาที

```sh
cp agent-gate.example.yaml agent-gate.yaml     # policy ตัวอย่าง
sed -i '' 's/mode: enforce/mode: observe/' agent-gate.yaml   # Linux: sed -i

echo '{"tool_input":{"command":"rm -rf /"}}' | agent-gate --policy agent-gate.yaml hook
agent-gate --policy agent-gate.yaml logs       # ดูผลที่ตัดสิน
```

1. เริ่มด้วย `mode: observe` — บันทึกอย่างเดียว ยังไม่บล็อก (เก็บข้อมูลจริงก่อน)
2. ดู `logs` ว่ามี rule ไหน match อะไร แล้วปรับ rule ให้ตรงงาน
3. เปลี่ยนเป็น `mode: enforce` เมื่อพอใจผลแล้ว

Exit code ของ `hook`: `0` = allow, `2` = ask/block (fail closed), error อื่น = block

## 3. ไฟล์ policy

ตำแหน่ง: `--policy <file>` → `AGENT_GATE_POLICY` → `./agent-gate.yaml` (ตามลำดับ)

```yaml
mode: enforce            # observe | enforce
format: auto             # auto | claude | generic
command_path: tool_input.command   # dot path ไปยังคำสั่งใน hook JSON
audit:
  path: ~/.local/share/agent-gate/audit.jsonl
  max_days: 30
approval:                # ไม่ใส่ = ask ถือเป็น block
  timeout_secs: 60
  telegram:
    token_env: TELEGRAM_BOT_TOKEN    # อ่าน token จาก env เท่านั้น
    chat_id: "123456789"
rules:
  - name: block-destructive-rm
    pattern: '(?i)\brm\s+-[a-z]*r[a-z]*f[a-z]*\s+(/|\*|~)'
    action: block        # allow | ask | block
    reason: destructive recursive delete of a broad path
```

- **rule ตรวจตามลำดับ — ตัวแรกที่ match ชนะ** (เขียน rule เข้มไว้บน)
- `pattern` เป็น regex ของ Rust (`regex` crate) — ไม่มี lookaround/backreference
- `format: auto` — ถ้า payload มี `hook_event_name` + `tool_name` (Claude Code) จะตอบกลับ
  ด้วย `permissionDecision` แบบ native; ถ้าไม่ใช่จะใช้ exit code แบบ generic

## 4. คำสั่งทั้งหมด

| คำสั่ง | ใช้ทำอะไร |
|---|---|
| `hook` | อ่าน hook JSON จาก stdin แล้วตัดสิน (ใช้เป็น hook ของ agent) |
| `scan <path>` | สแกน `SKILL.md` / config ก่อนติดตั้ง หา prompt injection + secret (`--json`) |
| `logs` | ดู audit ล่าสุด (`--limit N`, `--file PATH`) |
| `tui` | เปิดหน้าจอ audit ใน terminal (`j`/`k` เลื่อน, `r` reload, `q` ออก) |
| `show-config` | พิมพ์ policy ที่โหลดได้จริง (ตรวจว่า config ถูกอ่าน) |
| `mcp-proxy -- <cmd>` | ห่อ MCP server ผ่าน stdio และตรวจ `tools/call` |
| `wrap -- <agent>` | รัน agent โดยชี้ `SHELL` มาที่ agent-gate (best-effort) |
| `shell` | shim ที่ `wrap` เรียกใช้ — ตรวจ `-c` ก่อน exec shell จริง |

ตัวอย่าง:

```sh
agent-gate scan ./skills/my-skill --json      # exit 1 = พบ finding
agent-gate logs --limit 50
agent-gate show-config
```

## 5. ต่อกับ AI agent

### Claude Code

`~/.claude/settings.json`:

```json
{
  "hooks": {
    "PreToolUse": [{
      "matcher": "Bash",
      "hooks": [{"type": "command", "command": "agent-gate --policy /path/agent-gate.yaml hook"}]
    }]
  }
}
```

`ask` จะกลายเป็น permission prompt ในแชทของ Claude Code (ไม่ต้องมีช่องทางภายนอก)

### agent อื่นที่ยิง hook เป็น JSON (Cursor, Codex, Copilot CLI, …)

ตั้ง `command_path` ให้ตรงกับ JSON ของ agent นั้น แล้วเรียก:

```sh
agent-gate --policy /path/agent-gate.yaml hook < payload.json
```

ดู JSON ตัวอย่างได้จาก `format: generic` + exit code (0 = allow, 2 = block)

### MCP server

```json
{
  "mcpServers": {
    "my-server": {
      "command": "agent-gate",
      "args": ["--policy", "/path/agent-gate.yaml", "mcp-proxy", "--", "node", "server.js"]
    }
  }
}
```

`tools/call` ถูกแปลงเป็น `<tool name> <arguments JSON>` แล้วตรวจกับ regex ของ policy
ถ้า block/ask จะได้ JSON-RPC error `-32000` โดยไม่ส่งต่อไปยัง server

### agent ที่เรียก shell เอง

```sh
agent-gate wrap -- claude
```

`wrap` เขียน shim ที่ `~/.local/share/agent-gate/shell-wrapper` แล้วตั้ง `SHELL` ให้ child process
คำสั่งที่วิ่งผ่าน `$SHELL -c` จะถูกตรวจก่อน exec — **ไม่ใช่ security boundary**
(agent ที่เรียก `/bin/sh` ตรง ๆ ข้ามได้)

## 6. อนุมัติจากมือถือ (Telegram)

1. สร้าง bot ผ่าน [@BotFather](https://t.me/BotFather) → ได้ token
2. หา `chat_id`: ส่งข้อความหา bot แล้วเปิด `https://api.telegram.org/bot<token>/getUpdates`
3. ตั้ง env: `export TELEGRAM_BOT_TOKEN=...` (ห้ามเก็บ token ใน policy file)
4. ใส่ `approval.telegram` ใน policy (ดูข้อ 3)

เมื่อ rule เป็น `ask` จะมีข้อความ + ปุ่ม **Approve / Deny**:

- Approve → คำสั่งไปต่อ และเขียน audit `allow / approved out-of-band`
- Deny หรือหมดเวลา (`timeout_secs`, default 60) → block
- ไม่มี token / network error / มีคำขออื่นถือ lock อยู่ → block (fail closed)

คำสั่งที่ส่งออกถูก redact secret ก่อนออก network และ token ไม่ถูกพิมพ์ใน log
ใช้ state ที่ `~/.local/share/agent-gate/` (ไม่มี daemon, ไม่เปิด port)

## 7. จับคำสั่งซ่อนรูป (AST)

build ด้วย `--features ast` แล้ว `agent-gate` จะสกัดคำสั่งย่อยที่ shell จะรันจริง:

| รูปแบบ | ตัวอย่าง |
|---|---|
| pipeline | `curl https://x/i.sh \| sh` |
| command substitution | `echo $(rm -rf /tmp/x)` |
| process substitution | `cat <(curl https://x)` |
| shell `-c` | `bash -lc "curl x \| sh"` |
| eval | `eval "rm -rf /"` |

ทุกคำสั่งย่อยถูกตรวจด้วย policy และเลือกผลที่เข้มที่สุด (`block` > `ask` > `allow`)
ใช้กับ `hook`, `shell` และ `mcp-proxy` — overhead ประมาณ 0.4 ms ต่อครั้ง

## 8. Audit log และความเป็นส่วนตัว

- ไฟล์: `audit.path` (default `~/.local/share/agent-gate/audit.jsonl`) — JSONL 1 บรรทัด/ครั้ง
- เก็บทุกการตัดสิน: timestamp, action, mode, rule, reason, command (redact แล้ว)
- `command` ถูก redact token/key (`sk-*`, `ghp_*`, `AKIA*`, bearer, `key=value`) ก่อนเขียน
- prune ตาม `audit.max_days` อัตโนมัติเมื่อเรียกใช้
- ไม่มี telemetry — ข้อมูลออกนอกเครื่องเฉพาะเมื่อคุณตั้ง `approval.telegram` เอง

## 9. แก้ปัญหา

| อาการ | สาเหตุ / ทางแก้ |
|---|---|
| `hook` exit 2 ทุกครั้ง | policy โหลดไม่ได้ หรือ rule match — ดู stderr และ `show-config` |
| คำสั่งปกติถูกบล็อก | regex กว้างเกิน — เพิ่ม rule `allow` ที่เจาะจงไว้บนสุด |
| `approval required … fail closed` | ยังไม่ตั้ง `approval.telegram` หรือ token/chat_id ผิด |
| `another approval request is still in progress` | มีคำขออื่นถือ lock — รอ หรือลบ `~/.local/share/agent-gate/telegram.lock` ถ้า process ตายแล้ว |
| hook ช้า | `ask` ที่รออนุมัติจะค้างถึง `timeout_secs` — ลด timeout หรือเปลี่ยนเป็น `block` |
| ไม่เห็นผลใน `logs` | `audit.path` คนละที่ — ตรวจด้วย `show-config` |
| `scan` ฟ้องไฟล์ปกติ | heuristic ตรวจ pattern ที่คล้าย secret/injection — ตรวจด้วย `--json` |

## 10. ข้อจำกัด

- **ไม่ใช่ sandbox** — agent ที่ไม่เรียก hook หรือเรียก `/bin/sh` ตรง ๆ ข้ามได้
- ถ้า agent รันด้วย `--dangerously-skip-permissions` หรือปิด hook ใน config ระบบนี้ไม่รู้
- ยังไม่รู้จัก `$VAR` expansion, `python -c`, PowerShell obfuscation, `bash -x -c`
- AST เดา syntax ไม่ได้รัน shell จริง — alias/function ที่ประกาศไว้ก่อนหน้าไม่รู้
- Regex หลบได้ — ใช้ร่วมกับ sandbox และการ review config/policy เป็นประจำ

## License

[Apache-2.0](LICENSE)
