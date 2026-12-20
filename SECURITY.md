# Security Policy — agent-gate

## Supported Versions

| Version | Supported |
|---|---|
| latest on `main` | Yes |
| older tags | Best-effort (ไม่มี security fix) |

## ช่องทางรายงานช่องโหว่

หากพบช่องโหว่ในโปรเจกต์นี้:

1. **อย่าประกาศในที่สาธารณะ** (public issue / PR / social) — ช่องโหว่ของเครื่องมือนี้
   กระทบผู้ใช้ที่เอาไปเป็นด่านกัน AI agent โดยตรง
2. ใช้ **GitHub Private Vulnerability Reporting** — repo → **Security** → **Report a vulnerability** (แนะนำ)
3. ระบุ: ประเภทช่องโหว่, ขั้นตอน reproduce (ห้ามแนบข้อมูลจริง/secret), ผลกระทบที่คาดไว้
4. รอการยืนยัน — จะตอบกลับภายใน 48 ชั่วโมง

## สิ่งที่ถือว่าเป็นช่องโหว่ของโปรเจกต์นี้

- **Bypass policy** — คำสั่งที่ควรถูก block/ask แต่ผ่านไปได้ (รวมถึงการหลบผ่าน pipe/substitution)
- **Fail open** — กรณีที่ระบบควร block แต่กลับ allow (เช่น config พัง, approval timeout, parse error)
- **Secret leak** — token/credential หลุดใน audit log, stderr, ข้อความแจ้งเตือน หรือ webhook
- **Audit integrity** — เขียน/แก้ audit log ได้โดยไม่ผ่าน `agent-gate` หรือ redaction ถูกข้าม
- **Approval spoofing** — ปลอม/เล่นซ้ำคำอนุมัติ หรืออนุมัติจาก chat ที่ไม่ใช่ `chat_id` ที่ตั้งไว้
- **RCE ผ่าน parser** — input ที่ทำให้ `agent-gate` เอง crash หรือรันคำสั่ง (policy regex, hook JSON, AST)

ข้อจำกัดที่ **รู้อยู่แล้ว** และไม่ถือเป็นช่องโหว่ใหม่: agent ที่ไม่เรียก hook, agent ที่เรียก shell
ตรง ๆ โดยไม่ผ่าน `wrap`, `$VAR` expansion, `python -c` และ PowerShell obfuscation
(ดูหัวข้อ "ข้อจำกัด" ใน README)

## นโยบายความปลอดภัยของโปรเจกต์

- **ห้าม commit** `.env`, `.env.*` (ยกเว้น `.env.example`), private key, credential, audit log จริง
- `.env.example` ใช้ placeholder เท่านั้น (`CHANGE_ME`)
- Bot token / credential อ่านจาก environment variable เสมอ — ห้ามฝังใน policy file หรือโค้ด
- เปิด **secret scanning + push protection** และ **Dependabot alerts** บน repo
- ตรวจ `git status` ก่อน push ทุกครั้ง

## Security Checklist สำหรับผู้แก้โค้ด

- [ ] input จากภายนอก (hook JSON, policy, MCP payload) ถูก validate และไม่ `unwrap()`
- [ ] path ที่รับจาก user ถูก `audit::redact` ก่อนออก log/network
- [ ] กรณีผิดพลาดทุกจุดของ policy engine เป็น **fail closed** (block) ไม่ใช่ allow
- [ ] regex ใน rule ถูก compile ผ่าน `Regex::new` (ไม่ panic) และมี test
- [ ] การเปลี่ยนแปลงด้านความปลอดภัยมี test ที่พิสูจน์ว่า bypass เดิมถูกบล็อกแล้ว
- [ ] ไม่เพิ่ม dependency ที่ต้องใช้ OpenSSL/system library โดยไม่จำเป็น

## Dependency Security

- อัปเดต security patch ภายใน 7 วันหลังประกาศ
- commit `Cargo.lock` และ build ด้วย `--locked` ใน CI
- dependency ใหม่ต้องเป็น license ที่เข้ากันได้กับ Apache-2.0 (MIT, Apache-2.0, BSD, ISC)
  — ถ้าไม่ใช่ ต้องอธิบายเหตุผลใน PR ก่อน merge

## License

- **Project license:** [Apache-2.0](LICENSE)
- **Third-party license:** ดู `Cargo.lock` + หน้า license ของแต่ละ crate

## Data Privacy

- `agent-gate` ไม่ส่งข้อมูลออก network ยกเว้นเมื่อผู้ใช้ตั้ง `approval.telegram` เอง
- audit log เก็บเฉพาะ command ที่ redact แล้ว ที่ `~/.local/share/agent-gate/audit.jsonl`
  (ในเครื่องผู้ใช้) และ prune ตาม `audit.max_days`
- ไม่มี telemetry, ไม่มี analytics

## Incident Response

1. **Stop** — revoke bot token / ปิด approval channel
2. **Assess** — ตรวจ `agent-gate logs` ว่ามีคำสั่งใดหลุด policy
3. **Contain** — เปลี่ยน `mode: enforce` + เพิ่ม rule ปิดช่องที่พบ
4. **Fix** — แก้ root cause + เพิ่ม test ที่ reproduce
5. **Release** — ออก patch version และประกาศใน GitHub Security Advisory
