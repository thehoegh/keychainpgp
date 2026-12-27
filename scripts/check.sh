#!/usr/bin/env bash
# Run KeychainPGP checks. CI, the pre-push hook and scripts/forge-check.sh all
# call this script, so every place runs the same commands.
#
# Usage: scripts/check.sh <group>...
#   frontend  install, test, type-check and build the desktop frontend
#   rust      cargo fmt, clippy and tests for the workspace, UI crate included
#   wasm      cargo check the WASM crate for wasm32-unknown-unknown
#   audit     cargo audit
#   all       every group above
#
# The rust group compiles the UI crate, which embeds the frontend build, so run
# frontend first (or pass both; groups always run in the order listed above).
# Runs under Git Bash on Windows and the Bash 3.2 that ships with macOS.
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
frontend_dir="$root/crates/keychainpgp-ui/frontend"

usage() {
  sed -n 's/^#   /  /p; s/^# Usage: /Usage: /p' "$0" >&2
  exit 2
}

[ $# -gt 0 ] || usage

want_frontend=false
want_rust=false
want_wasm=false
want_audit=false
for group in "$@"; do
  case "$group" in
    frontend) want_frontend=true ;;
    rust) want_rust=true ;;
    wasm) want_wasm=true ;;
    audit) want_audit=true ;;
    all) want_frontend=true; want_rust=true; want_wasm=true; want_audit=true ;;
    *) echo "check.sh: unknown group '$group'" >&2; usage ;;
  esac
done

step() {
  printf '\n==> %s\n' "$*"
}

if [ "$want_frontend" = true ]; then
  cd "$frontend_dir"
  step "npm ci"
  npm ci
  step "Compile translations"
  npx paraglide-js compile --project ./project.inlang --outdir ./src/lib/paraglide
  step "Frontend unit tests"
  npm run test:unit
  step "svelte-check"
  npm run check
  step "Build frontend"
  npm run build
fi

if [ "$want_rust" = true ]; then
  if [ ! -f "$frontend_dir/build/index.html" ]; then
    echo "check.sh: the frontend is not built; run 'scripts/check.sh frontend' first" >&2
    exit 1
  fi
  cd "$root"
  step "cargo fmt"
  cargo fmt --all -- --check
  # The WASM crate is checked for its own target by the wasm group.
  step "cargo clippy"
  cargo clippy --workspace --all-targets --exclude keychainpgp-wasm -- -D warnings
  step "cargo test"
  cargo test --workspace
fi

if [ "$want_wasm" = true ]; then
  cd "$root"
  step "cargo check (wasm32-unknown-unknown)"
  cargo check -p keychainpgp-wasm --target wasm32-unknown-unknown
fi

if [ "$want_audit" = true ]; then
  cd "$root"
  step "cargo audit"
  cargo audit
fi

printf '\nAll requested checks passed.\n'
