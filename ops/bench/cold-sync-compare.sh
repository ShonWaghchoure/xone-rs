#!/usr/bin/env bash
# Repeatable XDC Mainnet cold-sync comparison.
#   ops/bench/cold-sync-compare.sh --baseline BIN --candidate BIN --peers FILE --pins FILE --out DIR
# See docs/ops/cold-sync-compare.md. Ethstats secrets stay in the environment and are never printed.
set -euo pipefail
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
exec python3 -I "$here/cold_sync_compare.py" "$@"
