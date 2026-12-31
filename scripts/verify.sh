#!/usr/bin/env bash
set -euo pipefail

# verify.sh — ตรวจโปรเจกต์ก่อนจบงาน: docs-check + lint + test
# ตรวจ stack อัตโนมัติจาก manifest (node/python/php/go/rust/java/ruby/.NET)
# Usage: ./scripts/verify.sh [--strict]
#   --strict  fail ถ้ามี check ที่ถูก skip (ไม่มี lint/test config หรือเครื่องมือ)

cd "$(dirname "${BASH_SOURCE[0]}")/.."

strict=0
for arg in "$@"; do
  case "$arg" in
    --strict) strict=1 ;;
    -h|--help) echo "Usage: ./scripts/verify.sh [--strict]"; exit 0 ;;
    *) echo "ERROR: unknown option '$arg'" >&2; exit 1 ;;
  esac
done

skipped=0
skip() { echo "SKIP: $1"; skipped=$((skipped + 1)); }
# not-applicable ไม่นับเป็น skip (เช่น checkout ที่ไม่มี docs tooling)
na() { echo "N/A: $1"; }

has_script() {
  local name="$1"
  [[ -f package.json ]] && node -e "const p=require('./package.json'); process.exit((p.scripts&&p.scripts['$name'])?0:1)" 2>/dev/null
}

is_dotnet() { compgen -G '*.csproj' >/dev/null 2>&1 || compgen -G '*.sln' >/dev/null 2>&1; }

echo "== docs-check =="
if [[ -f scripts/docs-check.sh ]]; then
  ./scripts/docs-check.sh
else
  na "docs-check.sh not present in this checkout"
fi
if [[ -f scripts/check-docs-impact.py ]] && command -v python3 >/dev/null 2>&1; then
  python3 scripts/check-docs-impact.py
fi
if [[ -f scripts/version-check.py ]] && command -v python3 >/dev/null 2>&1; then
  python3 scripts/version-check.py
fi
if [[ -f scripts/sync-readme.py ]] && command -v python3 >/dev/null 2>&1; then
  python3 scripts/sync-readme.py --check
fi
if [[ -f scripts/sync-visuals.py ]] && command -v python3 >/dev/null 2>&1; then
  python3 scripts/sync-visuals.py --check
fi

echo "== lint =="
if [[ -f package.json ]]; then
  if has_script lint; then
    if command -v pnpm >/dev/null 2>&1; then pnpm lint; elif command -v npm >/dev/null 2>&1; then npm run lint; else echo "ERROR: node project but no pnpm/npm"; exit 1; fi
  else
    skip "no lint script in package.json"
  fi
elif [[ -f pyproject.toml ]]; then
  if command -v uv >/dev/null 2>&1 && uv run ruff --version >/dev/null 2>&1; then uv run ruff check .
  else skip "ruff not configured (uv)"; fi
elif [[ -f composer.json ]]; then
  if [[ -x vendor/bin/pint ]]; then vendor/bin/pint --test; else skip "pint not installed"; fi
elif [[ -f go.mod ]]; then
  if command -v golangci-lint >/dev/null 2>&1; then golangci-lint run
  elif command -v go >/dev/null 2>&1; then go vet ./...
  else skip "go not installed"; fi
elif [[ -f Cargo.toml ]]; then
  if command -v cargo >/dev/null 2>&1 && cargo clippy --version >/dev/null 2>&1; then
    cargo clippy --all-targets -- -D warnings
    cargo clippy --all-targets --all-features -- -D warnings
  else skip "cargo/clippy not installed"; fi
elif [[ -f pom.xml ]]; then
  if command -v mvn >/dev/null 2>&1; then mvn -q -DskipTests compile
  else skip "mvn not installed"; fi
elif [[ -f build.gradle || -f build.gradle.kts ]]; then
  if [[ -x ./gradlew ]]; then ./gradlew compileJava -q
  else skip "gradlew not found"; fi
elif [[ -f Gemfile ]]; then
  if command -v bundle >/dev/null 2>&1 && bundle exec rubocop --version >/dev/null 2>&1; then bundle exec rubocop
  else skip "rubocop not configured"; fi
elif is_dotnet; then
  if command -v dotnet >/dev/null 2>&1; then dotnet build --nologo -warnaserror
  else skip "dotnet not installed"; fi
else
  skip "no lint configured for this project type"
fi

echo "== test =="
if [[ -f package.json ]]; then
  if has_script test; then
    if command -v pnpm >/dev/null 2>&1; then pnpm test; elif command -v npm >/dev/null 2>&1; then npm test; else echo "ERROR: node project but no pnpm/npm"; exit 1; fi
  else
    skip "no test script in package.json"
  fi
elif [[ -f pyproject.toml ]]; then
  if command -v uv >/dev/null 2>&1 && uv run pytest --version >/dev/null 2>&1; then uv run pytest
  else skip "pytest not configured (uv)"; fi
elif [[ -f composer.json ]]; then
  if [[ -x vendor/bin/phpunit ]]; then vendor/bin/phpunit
  elif [[ -f artisan ]]; then php artisan test
  else skip "no test runner (phpunit/artisan) found"; fi
elif [[ -f go.mod ]]; then
  if command -v go >/dev/null 2>&1; then go test ./...
  else skip "go not installed"; fi
elif [[ -f Cargo.toml ]]; then
  if command -v cargo >/dev/null 2>&1; then
    cargo test
    cargo test --features ast
  else skip "cargo not installed"; fi
elif [[ -f pom.xml ]]; then
  if command -v mvn >/dev/null 2>&1; then mvn -q test
  else skip "mvn not installed"; fi
elif [[ -f build.gradle || -f build.gradle.kts ]]; then
  if [[ -x ./gradlew ]]; then ./gradlew test -q
  else skip "gradlew not found"; fi
elif [[ -f Gemfile ]]; then
  if command -v bundle >/dev/null 2>&1 && bundle exec rspec --version >/dev/null 2>&1; then bundle exec rspec
  else skip "rspec not configured"; fi
elif is_dotnet; then
  if command -v dotnet >/dev/null 2>&1; then dotnet test --nologo
  else skip "dotnet not installed"; fi
else
  skip "no test configured for this project type"
fi

if [[ "$strict" -eq 1 && "$skipped" -gt 0 ]]; then
  echo "STRICT FAIL — มี check ที่ถูก skip $skipped รายการ (ตั้ง lint/test ให้ครบก่อน go-live)" >&2
  exit 1
fi

echo "== verify OK =="
