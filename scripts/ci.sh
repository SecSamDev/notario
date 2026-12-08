#!/usr/bin/env bash
# What CI runs, in one command. Keep this and .github/workflows/ci.yml in sync.
#   scripts/ci.sh          full gate
#   scripts/ci.sh --fast   skip docs, cargo deny and check-docs
# scripts/e2e.sh (Docker, SoftHSM2, lego) stays a local check before each release.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

FAST=0
[[ "${1:-}" == "--fast" ]] && FAST=1

step() { printf '\n==> %s\n' "$*"; }

step "fmt";    cargo fmt --check
step "clippy"; cargo clippy --workspace --all-targets --all-features -- -D warnings
step "clippy (no default features)"
cargo clippy --workspace --all-targets --no-default-features -- -D warnings
step "test";   cargo test --workspace --all-features

if [[ $FAST -eq 0 ]]; then
  step "doc";  RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --all-features
  step "check-docs"; python3 scripts/check-docs.py
  if command -v cargo-deny >/dev/null; then
    step "deny"; cargo deny check
  else
    echo "cargo-deny not installed: cargo install --locked cargo-deny" >&2; exit 1
  fi
fi
printf '\nOK\n'
