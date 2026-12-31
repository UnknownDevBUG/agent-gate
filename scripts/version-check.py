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
    ):
        asset_path = ROOT / asset
        if not asset_path.exists() or asset_path.stat().st_size == 0:
            errors.append(f"Required README visual asset missing or empty: {asset}")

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

    if errors:
        for e in errors:
            print(f"VERSION DRIFT: {e}", file=sys.stderr)
        return 1

    print(
        f"Version check OK (v{ver} aligned across Cargo.toml, Cargo.lock, CHANGELOG.md, USAGE.md, README.md, ROADMAP.md, internal docs + assets)."
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
