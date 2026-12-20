#!/bin/sh
# One-line installer for agent-gate (macOS Apple Silicon/Intel & Linux x86_64).
# Downloads the prebuilt release binary (with --features ast) and verifies SHA-256 checksum.
#
# Usage:
#   curl -LsSf https://raw.githubusercontent.com/UnknownDevBUG/agent-gate/main/install.sh | sh
#   AGENT_GATE_VERSION=v0.3.0 curl -LsSf .../install.sh | sh

set -eu

REPO="${AGENT_GATE_REPO:-UnknownDevBUG/agent-gate}"
INSTALL_DIR="${AGENT_GATE_INSTALL_DIR:-$HOME/.local/bin}"

need() {
  if ! command -v "$1" >/dev/null 2>&1; then
    echo "agent-gate install: required tool '$1' not found" >&2
    exit 1
  fi
}

need curl

OS="$(uname -s)"
ARCH="$(uname -m)"

case "${OS}/${ARCH}" in
  Darwin/arm64|Darwin/aarch64) TARGET="aarch64-apple-darwin" ;;
  Darwin/x86_64)               TARGET="x86_64-apple-darwin" ;;
  Linux/x86_64)                TARGET="x86_64-unknown-linux-gnu" ;;
  *)
    echo "agent-gate install: unsupported platform ${OS}/${ARCH}" >&2
    echo "build from source with: cargo install --git https://github.com/${REPO} --locked --features ast" >&2
    exit 1
    ;;
esac

if [ -n "${AGENT_GATE_VERSION:-}" ]; then
  VERSION="$AGENT_GATE_VERSION"
else
  VERSION="$(curl -LsSf "https://api.github.com/repos/${REPO}/releases/latest" \
    | sed -n 's/.*"tag_name":[[:space:]]*"\([^"]*\)".*/\1/p' | head -n 1)"
  if [ -z "$VERSION" ]; then
    echo "agent-gate install: could not resolve latest release tag from ${REPO}" >&2
    exit 1
  fi
fi

ASSET="agent-gate-${VERSION}-${TARGET}"
BASE_URL="https://github.com/${REPO}/releases/download/${VERSION}"
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

echo "Downloading ${ASSET}..."
curl -LsSf "${BASE_URL}/${ASSET}" -o "${TMP_DIR}/${ASSET}"
curl -LsSf "${BASE_URL}/SHA256SUMS.txt" -o "${TMP_DIR}/SHA256SUMS.txt"

EXPECTED="$(grep " ${ASSET}\$" "${TMP_DIR}/SHA256SUMS.txt" | awk '{print $1}')"
if [ -z "$EXPECTED" ]; then
  echo "agent-gate install: checksum entry for ${ASSET} not found in SHA256SUMS.txt" >&2
  exit 1
fi

if command -v sha256sum >/dev/null 2>&1; then
  ACTUAL="$(sha256sum "${TMP_DIR}/${ASSET}" | awk '{print $1}')"
elif command -v shasum >/dev/null 2>&1; then
  ACTUAL="$(shasum -a 256 "${TMP_DIR}/${ASSET}" | awk '{print $1}')"
else
  echo "agent-gate install: neither sha256sum nor shasum found — refusing unverified install" >&2
  exit 1
fi

if [ "$ACTUAL" != "$EXPECTED" ]; then
  echo "agent-gate install: SHA-256 mismatch for ${ASSET}!" >&2
  echo "  expected: ${EXPECTED}" >&2
  echo "  actual:   ${ACTUAL}" >&2
  exit 1
fi

mkdir -p "$INSTALL_DIR"
chmod 0755 "${TMP_DIR}/${ASSET}"
mv "${TMP_DIR}/${ASSET}" "${INSTALL_DIR}/agent-gate"

echo "Installed agent-gate ${VERSION} to ${INSTALL_DIR}/agent-gate (SHA-256 verified)"
case ":${PATH}:" in
  *":${INSTALL_DIR}:"*) ;;
  *)
    echo "Add to PATH: export PATH=\"${INSTALL_DIR}:\$PATH\""
    ;;
esac
echo "Next: run 'agent-gate setup' to auto-configure Claude Code / Cursor / Gemini CLI hooks"
