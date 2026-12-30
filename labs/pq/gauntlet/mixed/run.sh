#!/bin/bash
# One full G4 pass on an initialised and started lab W (mixed.sh init; XONE_SEATS=xonego mixed.sh up): every lab.py
# step in order, then the report. xOneGo cannot seal V1, so an xOneRS stand-in holds its seat until block 95.
# The 0x0101 inputs are W/pc-vectors.json (pc_vectors.py; PC_PY = a Python with `slh-dsa` makes them here).
set -u
W=$(realpath "$1"); here=$(cd "$(dirname "$0")" && pwd); L() { python3 "$here/lab.py" "$W" "$@"; }
waith() { while [ "$(cast bn --rpc-url http://127.0.0.1:$((${PORT_BASE:-11400} + 109)) 2>/dev/null || echo 0)" -lt "$1" ]; do sleep 10; done; }
[ -e "$W/pc-vectors.json" ] || [ -z "${PC_PY:-}" ] || "$PC_PY" "$here/pc_vectors.py" "$here/../../../.." "$W/pc-vectors.json"
waith 95; L swap xonego
waith 120; python3 "$here/readback.py" "$W" > "$W/readback-early.txt" 2>&1
waith 1550; L txs; L precompiles
python3 "$here/readback.py" "$W" > "$W/readback-before-row.txt" 2>&1
L rotate
L cross 3
L proofs
L timeout
L restarts
L report
