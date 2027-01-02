#!/usr/bin/env python3
"""Verify that version numbers agree across Cargo.toml, Cargo.lock, CHANGELOG.md, and USAGE.md.

Usage:
  python3 scripts/version-check.py               # verify all version references agree
  python3 scripts/version-check.py --notes 1.4.1 # print CHANGELOG.md release notes for 1.4.1
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def cargo_version() -> str:
    text = (ROOT / "Cargo.toml").read_text(encoding="utf-8")
    m = re.search(r'^version\s*=\s*"([^"]+)"', text, re.MULTILINE)
    if not m:
        sys.exit("ERROR: cannot parse version from Cargo.toml")
    return m.group(1)


def cargo_lock_version() -> str | None:
    lock = ROOT / "Cargo.lock"
    if not lock.exists():
        return None
    text = lock.read_text(encoding="utf-8")
    m = re.search(
        r'name\s*=\s*"agent-gate"\s*\nversion\s*=\s*"([^"]+)"', text, re.MULTILINE
    )
    return m.group(1) if m else None


def changelog_versions() -> list[str]:
    text = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    return re.findall(r"^## \[(\d+\.\d+\.\d+)\]", text, re.MULTILINE)


def extract_notes(version: str) -> str:
    text = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    m = re.search(
        rf"^## \[{re.escape(version)}\][^\n]*\n(.*?)(?=^## \[|\Z)",
        text,
        re.MULTILINE | re.DOTALL,
    )
    if not m:
        sys.exit(f"ERROR: CHANGELOG.md has no section for [{version}]")
    return m.group(1).strip()


def main() -> int:
    parser = argparse.ArgumentParser(description="Validate agent-gate version alignment.")
    parser.add_argument("--notes", metavar="VERSION", help="Print changelog notes for VERSION")
    args = parser.parse_args()

    if args.notes:
        ver = args.notes.lstrip("v")
        print(extract_notes(ver))
        return 0

    ver = cargo_version()
    errors: list[str] = []

    lock_ver = cargo_lock_version()
    if lock_ver and lock_ver != ver:
        errors.append(f"Cargo.lock has agent-gate {lock_ver}, expected {ver}")

    cl_vers = changelog_versions()
    if not cl_vers:
        errors.append("CHANGELOG.md has no released version sections")
    elif cl_vers[0] != ver:
        errors.append(f"CHANGELOG.md latest section is [{cl_vers[0]}], expected [{ver}]")

    usage = ROOT / "USAGE.md"
    if usage.exists():
        usage_text = usage.read_text(encoding="utf-8")
        if f"agent-gate-v{ver}-" not in usage_text:
            errors.append(f"USAGE.md release binary example does not reference v{ver}")

    readme = ROOT / "README.md"
    if readme.exists():
        readme_text = readme.read_text(encoding="utf-8")
        if f"v{ver}" not in readme_text:
            errors.append(f"README.md does not reference current release v{ver}")

    roadmap = ROOT / "ROADMAP.md"
    if roadmap.exists():
        roadmap_text = roadmap.read_text(encoding="utf-8")
        if f"`v{ver}` (current)" not in roadmap_text:
            errors.append(f"ROADMAP.md does not list `v{ver}` (current) under shipped foundation")

    for asset in (
        "assets/demo.gif",
        "assets/tui-monitor.png",
        "assets/tui-tokens.png",
        "assets/report-preview.png",
        "assets/radar-dark.svg",
        "assets/radar-light.svg",
        "assets/manifest.json",
        "assets/explainers/how-it-works.jpg",
        "assets/explainers/broker-egress.jpg",
        "assets/explainers/session-taint.jpg",
    ):
        asset_path = ROOT / asset
        if not asset_path.exists() or asset_path.stat().st_size == 0:
            errors.append(f"Required README visual asset missing or empty: {asset}")

    # Radar SVG charts must reflect the current release version (no stale v1.5.0 chart on v1.6.1).
    for svg_rel in ("assets/radar-dark.svg", "assets/radar-light.svg"):
        svg_path = ROOT / svg_rel
        if svg_path.exists():
            if f"v{ver}" not in svg_path.read_text(encoding="utf-8"):
                errors.append(
                    f"{svg_rel} does not reference current release v{ver} (regenerate radar SVG)"
                )

    # Internal docs drift guard (runs only in private checkout where docs/ exists).
    internal_version_docs = (
        "docs/product/README.md",
        "docs/product/quality-attributes.md",
        "docs/security/README.md",
        "docs/security/threat-model.md",
        "HANDOFF.md",
    )
    for rel in internal_version_docs:
        doc_path = ROOT / rel
        if doc_path.exists():
            if f"v{ver}" not in doc_path.read_text(encoding="utf-8"):
                errors.append(f"{rel} does not reference current release v{ver}")

    # Mechanical truth checks: code reality vs documentation counts & LOC budget.
    main_rs = ROOT / "src/main.rs"
    if main_rs.exists():
        m = re.search(r"enum Command \{(.*?)\n\}", main_rs.read_text(encoding="utf-8"), re.S)
        if m:
            variants = re.findall(
                r"^\s{4}(?:#\[[^\n]+\]\n\s{4})*([A-Z][A-Za-z0-9]+)\b", m.group(1), re.M
            )
            cmd_count = len(variants)
            for rel in ("USAGE.md", "docs/api/README.md", "docs/README.md", "docs/manuals/user-guide.md"):
                p = ROOT / rel
                if p.exists():
                    txt = p.read_text(encoding="utf-8")
                    if f"{cmd_count} subcommands" not in txt and f"{cmd_count} คำสั่ง" not in txt:
                        errors.append(
                            f"{rel} CLI subcommand count drifted from src/main.rs ({cmd_count})"
                        )
            # Verify README.md documents every CLI subcommand and every `#[arg(long ...)]` flag dynamically from src/main.rs.
            if readme.exists():
                readme_txt = readme.read_text(encoding="utf-8")
                for variant in variants:
                    kebab = re.sub(r"(?<!^)([A-Z])", r"-\1", variant).lower()
                    if f"`{kebab}" not in readme_txt:
                        errors.append(
                            f"README.md missing CLI subcommand `{kebab}` defined in src/main.rs"
                        )
                # Dynamically extract every `--long` flag defined on Command variants in src/main.rs.
                cmd_body = m.group(1)
                discovered_flags: set[str] = set()
                for fm in re.finditer(
                    r"#\[arg\(([^]]*)\)\]\s*\n\s*([a-z_][a-z0-9_]*)\s*:", cmd_body
                ):
                    attrs, field = fm.group(1), fm.group(2)
                    if "long" not in attrs:
                        continue
                    lm = re.search(r'long\s*=\s*"([^"]+)"', attrs)
                    flag = f"--{lm.group(1) if lm else field.replace('_', '-')}"
                    discovered_flags.add(flag)
                for flag in sorted(discovered_flags):
                    if flag not in readme_txt:
                        errors.append(
                            f"README.md missing CLI flag `{flag}` defined in src/main.rs (run `python3 scripts/sync-readme.py`)"
                        )

    err_doc = ROOT / "docs/reference/error-codes.md"
    docs_router = ROOT / "docs/README.md"
    if err_doc.exists() and docs_router.exists():
        err_nums = [int(x) for x in re.findall(r"\bERR-(\d{3})\b", err_doc.read_text(encoding="utf-8"))]
        if err_nums:
            max_err = max(err_nums)
            expected_range = f"ERR-001..{max_err:03d}"
            if expected_range not in docs_router.read_text(encoding="utf-8"):
                errors.append(
                    f"docs/README.md error catalog range drifted (expected {expected_range})"
                )

    # File-size budget guard (STD-ARCHITECTURE: new modules <= 500 non-test LOC; legacy files frozen at ceiling).
    legacy_ceilings = {
        "ast.rs": 940,
        "audit.rs": 710,
        "config.rs": 900,
        "connectors.rs": 1030,
        "doctor.rs": 640,
        "main.rs": 1160,
        "mcp.rs": 800,
        "policy.rs": 620,
        "report.rs": 720,
        "tui.rs": 1220,
        "tui_views.rs": 600,
    }
    src_root = ROOT / "src"
    for src_file in sorted(src_root.rglob("*.rs")):
        rel = src_file.relative_to(src_root).as_posix()
        if src_file.name == "tests.rs":
            continue
        text = src_file.read_text(encoding="utf-8")
        prod = re.split(r"\n#\[cfg\(test\)\]\s*\nmod\s+", text, maxsplit=1)[0]
        loc = len(prod.splitlines())
        ceiling = legacy_ceilings.get(rel, 500)
        if loc > ceiling:
            errors.append(
                f"src/{rel} exceeds non-test LOC budget ({loc} > {ceiling}); split into a submodule"
            )

    # Verify CONTRIBUTING.md Layout table stays in sync with real src/**/*.rs modules (no missing or deleted files).
    contributing = ROOT / "CONTRIBUTING.md"
    if contributing.exists():
        contrib_txt = contributing.read_text(encoding="utf-8")
        real_modules = {
            f"src/{p.relative_to(src_root).as_posix()}"
            for p in sorted(src_root.rglob("*.rs"))
        }
        listed_modules = set(re.findall(r"`(src/[a-zA-Z0-9_./-]+\.rs)`", contrib_txt))
        for missing in sorted(real_modules - listed_modules):
            errors.append(f"CONTRIBUTING.md Layout missing source module `{missing}`")
        for stale in sorted(listed_modules - real_modules):
            errors.append(f"CONTRIBUTING.md Layout references non-existent module `{stale}`")

    # Automated recurrence-prevention guards (STD-ARCHITECTURE Section 3.1):
    # 1. No subprocess `Command::new("ps")` anywhere in production src/ (use native proctree).
    # 2. Single HTTP/1.1 wire parser (src/http_wire.rs only; no duplicate hand-rolled parsers).
    # 3. Single SKIP_DIRS catalog (src/catalog.rs only; no copy-pasted directory lists).
    # 4. Streaming BufReader on hot log loaders (no whole-file read_to_string in tui::load / audit::verify_chain).
    http_parser_files: list[str] = []
    skip_dirs_files: list[str] = []
    for src_file in sorted(src_root.rglob("*.rs")):
        rel = src_file.relative_to(src_root).as_posix()
        if src_file.name == "tests.rs":
            continue
        prod = re.split(r"\n#\[cfg\(test\)\]\s*\nmod\s+", src_file.read_text(encoding="utf-8"), maxsplit=1)[0]
        if 'Command::new("ps")' in prod:
            errors.append(f"src/{rel} spawns `ps` subprocess (use crate::proctree native OS API)")
        if re.search(r"fn\s+read_http1?_request\b", prod) and rel != "http_wire.rs" and rel != "proxy/http.rs":
            http_parser_files.append(f"src/{rel}")
        if re.search(r"const\s+SKIP_DIRS\s*:", prod) and rel != "catalog.rs":
            skip_dirs_files.append(f"src/{rel}")
    for dup in http_parser_files:
        errors.append(f"{dup} duplicates HTTP request parser (delegate to crate::http_wire)")
    for dup in skip_dirs_files:
        errors.append(f"{dup} duplicates const SKIP_DIRS (import crate::catalog::SKIP_DIRS)")

    tui_rs = src_root / "tui.rs"
    if tui_rs.exists():
        m_load = re.search(r"pub fn load\([^)]*\) -> Vec<Entry> \{(.*?)\n\}", tui_rs.read_text(encoding="utf-8"), re.S)
        if m_load and "read_to_string" in m_load.group(1):
            errors.append("src/tui.rs::load uses fs::read_to_string (must stream via BufReader)")
    audit_rs = src_root / "audit.rs"
    if audit_rs.exists():
        m_vc = re.search(r"pub fn verify_chain\([^)]*\) -> Result<ChainVerifyReport> \{(.*?)\n\}", audit_rs.read_text(encoding="utf-8"), re.S)
        if m_vc and "read_to_string" in m_vc.group(1):
            errors.append("src/audit.rs::verify_chain uses fs::read_to_string (must stream via BufReader)")

    # 5. No-AI-Slop public docs guard (STD-DOCS-STYLE): zero banned buzzwords, zero prose em-dashes, no >6 bold-colon bullet walls.
    banned_slop_re = re.compile(
        r"\b(delve|foster|leverage|utilize|facilitate|empower|streamline|robust|cutting-edge|"
        r"paradigm|game[- ]changer|tapestry|realm|beacon|multifaceted|meticulous|intricate|"
        r"paramount|transformative|elevate|embark|supercharge|harness|ever-evolving|"
        r"seamless|effortless|world-class|next-generation|revolutionary)\b",
        re.IGNORECASE,
    )
    for pub_doc in ("README.md", "SECURITY.md", "USAGE.md", "CONTRIBUTING.md", "ROADMAP.md"):
        doc_p = ROOT / pub_doc
        if not doc_p.exists():
            continue
        bold_bullet_run = 0
        for lineno, line in enumerate(doc_p.read_text(encoding="utf-8").splitlines(), 1):
            if banned_slop_re.search(line):
                errors.append(f"{pub_doc}:{lineno} contains banned AI-slop buzzword")
            # Allow empty-cell placeholder `| — |` inside Markdown tables; forbid prose em-dashes.
            if "\u2014" in line and not line.lstrip().startswith("|"):
                errors.append(f"{pub_doc}:{lineno} contains prose em-dash (replace with `:`, `,`, or parentheses)")
            if re.match(r"^- \*\*[^*]+:\*\*", line):
                bold_bullet_run += 1
                if bold_bullet_run > 6:
                    errors.append(f"{pub_doc}:{lineno} exceeds 6 consecutive bold-colon bullets (use a concise table or prose)")
            else:
                bold_bullet_run = 0

    # 6. Zero em-dashes in production Rust source (STD-ARCHITECTURE).
    # 7. Function-length ceiling (new/refactored fns <= 120 LOC; remaining legacy fns frozen at ceiling).
    legacy_fn_ceilings = {
        "ast.rs::unwrap_prefixes": 145,
        "config.rs::merge_configs": 130,
        "impact.rs::classify_rule": 135,
        "main.rs::run": 225,
        "main.rs::run_hook": 185,
        "mcp.rs::run": 170,
        "mcp_http/mod.rs::handle_connection": 135,
        "sandbox/macos.rs::build_profile": 150,
        "tui.rs::event_loop": 135,
        "tui_views.rs::draw_settings_tab": 175,
    }
    for src_file in sorted(src_root.rglob("*.rs")):
        rel = src_file.relative_to(src_root).as_posix()
        if src_file.name == "tests.rs":
            continue
        prod_text = re.split(r"\n#\[cfg\(test\)\]\s*\nmod\s+", src_file.read_text(encoding="utf-8"), maxsplit=1)[0]
        if "\u2014" in prod_text:
            errors.append(f"src/{rel} contains em-dash character (use `:`, `-`, or `;`)")
        prod_lines = prod_text.splitlines()
        fn_start = fn_name = None
        depth = 0
        for idx, line in enumerate(prod_lines, 1):
            m_fn = re.match(r"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?fn\s+([a-zA-Z0-9_]+)", line)
            if m_fn and depth == 0:
                fn_start, fn_name = idx, m_fn.group(1)
            depth += line.count("{") - line.count("}")
            if fn_start and depth <= 0 and "{" in "".join(prod_lines[fn_start - 1 : idx]):
                fn_len = idx - fn_start + 1
                key = f"{rel}::{fn_name}"
                fn_cap = legacy_fn_ceilings.get(key, 120)
                if fn_len > fn_cap:
                    errors.append(
                        f"src/{rel}:{fn_start} fn {fn_name}() exceeds LOC budget ({fn_len} > {fn_cap}); split into helpers"
                    )
                fn_start = None
                depth = 0

    # 8. Use Case alignment guard: every UC-NN in traceability-matrix.md must exist in docs/product/README.md.
    trace_doc = ROOT / "docs/testing/traceability-matrix.md"
    prod_doc = ROOT / "docs/product/README.md"
    if trace_doc.exists() and prod_doc.exists():
        trace_ucs = set(re.findall(r"\bUC-(\d{2})\b", trace_doc.read_text(encoding="utf-8")))
        prod_ucs = set(re.findall(r"\bUC-(\d{2})\b", prod_doc.read_text(encoding="utf-8")))
        for missing_uc in sorted(trace_ucs - prod_ucs):
            errors.append(
                f"docs/product/README.md missing UC-{missing_uc} (present in docs/testing/traceability-matrix.md)"
            )

    # 9. Public README Configuration coverage guard: core top-level policy sections must stay documented.
    readme_p = ROOT / "README.md"
    if readme_p.exists():
        readme_txt = readme_p.read_text(encoding="utf-8")
        m_cfg = re.search(r"## Configuration(.*?)(?=\n## |\Z)", readme_txt, re.S)
        cfg_block = m_cfg.group(1) if m_cfg else ""
        for key in ("autonomy:", "approval:", "shield:", "taint:", "broker:", "sandbox:", "traffic:", "audit:"):
            if key not in cfg_block:
                errors.append(f"README.md ## Configuration missing top-level policy key `{key}`")

    if errors:
        for e in errors:
            print(f"VERSION DRIFT: {e}", file=sys.stderr)
        return 1

    print(
        f"Version check OK (v{ver} aligned across public/internal docs, CLI/ERR counts, LOC budget + assets)."
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
