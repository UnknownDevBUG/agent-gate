# Contributing — agent-gate

ขอบคุณที่สนใจช่วย งานนี้เน้น **binary เดียว เบา ไม่มี daemon** และ **fail closed** — การเปลี่ยนแปลง
ที่เพิ่ม dependency หนัก เพิ่ม network call หรือเปลี่ยนพฤติกรรม default ต้องอธิบายเหตุผลใน PR

## เริ่มพัฒนา

```sh
git clone https://github.com/UnknownDevBUG/agent-gate && cd agent-gate
cargo build                # default build (ไม่มี dependency เสริม)
cargo test                 # 20 unit + 10 integration
./scripts/verify.sh         # clippy -D warnings + tests (+ docs-check ถ้า checkout นี้มี docs)
```

## Optional features

```sh
cargo test --features ast   # shell AST expansion (tree-sitter-bash)
```

`ast` เพิ่ม C compiler requirement ตอน build — CI รันเฉพาะ Linux
ถ้าแก้โค้ดใน `src/ast.rs` หรือ `src/approval.rs` ต้องรันเทสต์ตาม feature ที่เกี่ยวข้อง

## กติกา PR

- 1 PR = 1 เรื่อง, ข้อความ commit ภาษาไทยหรืออังกฤษได้ แต่ต้องบอก **why**
- ต้องผ่าน `./scripts/verify.sh` (clippy `-D warnings` ไม่ผ่าน = ไม่ merge)
- โค้ดใหม่ที่มี branch/loop/parser ต้องมี test หรือ assert-based check
- ความปลอดภัย: ห้าม log secret, ห้ามเพิ่ม `unwrap()` บน input จากภายนอก,
  path ที่รับจาก user ต้องผ่าน `audit::redact` ก่อนออก network/log
- เปลี่ยนพฤติกรรม default หรือ policy schema → อัปเดต `agent-gate.example.yaml`,
  `README.md`, `CHANGELOG.md` และบันทึกการตัดสินใจในเอกสารภายใน (ไม่ขึ้น public)
- ห้าม commit `.env`, token, audit log จริง หรือ binary build

## โครงสร้าง

| ไฟล์ | หน้าที่ |
|---|---|
| `src/main.rs` | CLI (clap), wiring ของทุก subcommand |
| `src/policy.rs` | rule matching (first match wins) + `evaluate_any` |
| `src/ast.rs` | shell AST expansion (feature `ast`) |
| `src/approval.rs` | out-of-band approval ผ่าน Telegram (fail closed) |
| `src/audit.rs` | audit JSONL, redact, prune |
| `src/scan.rs` | pre-install scanner (`SKILL.md`, MCP config) |
| `src/tui.rs` | terminal UI สำหรับ audit log |

## License

ส่ง PR ถือว่าตกลงให้เผยแพร่ภายใต้ [Apache-2.0](LICENSE)
