#!/usr/bin/env bash
# Unsafe/FFI audit table of the `xone` release tree. Prints markdown on stdout:
#   ci/unsafe-audit.sh > /tmp/unsafe-ffi-audit.md
#   ci/unsafe-audit.sh --check   # compare against the current table without overwriting reviews
# Method: cargo tree (exact package set) + cargo metadata (sources) + grep of `unsafe` in the
# vendored sources (ci/unsafe-audit.py). `cargo geiger` is not used: it re-parses sources with
# its own parser and lags the toolchain; run `cargo geiger -p xone` by hand as a cross-check.
set -euo pipefail
cd "$(dirname "$0")/.."
target=x86_64-unknown-linux-gnu
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
cargo tree --locked -p xone --target "$target" -e normal,build --prefix depth --format '|{p}' > "$tmp/tree"
# Retain packages used both at build time and through normal dependencies.
cargo tree --locked -p xone --target "$target" -e normal,no-proc-macro --prefix depth --format '|{p}' > "$tmp/normal"
cargo metadata --format-version 1 --locked --filter-platform "$target" |
  python3 -I ci/unsafe-audit.py "$tmp/tree" "$tmp/normal" > "$tmp/table"
case "${1:-}" in
  "") cat "$tmp/table" ;;
  --check) python3 -I ci/unsafe-audit-drift.py "$tmp/table" docs/assurance/unsafe-ffi-audit.md ;;
  *) echo 'usage: ci/unsafe-audit.sh [--check]' >&2; exit 2 ;;
esac
