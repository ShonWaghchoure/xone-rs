#!/usr/bin/env bash
# PGO training workload for an instrumented `xone` binary (see ci/build-pgo.sh).
#   ci/pgo-train.sh <instrumented-xone> <profraw-dir>
# 1. Checks the pinned inputs in ci/pgo/training-inputs.sha256.
# 2. Block replay: turns the pinned XDC block vector (JSON lines with the block RLP in "raw")
#    into a block file and imports it into a fresh scratch datadir, which runs header checks,
#    execution, trie updates and database commits.
# 3. RPC corpus: starts a node on that datadir with HTTP JSON-RPC on 127.0.0.1 only, no peers
#    and no discovery, sends every request of the pinned corpus in file order, and stops the
#    node with SIGTERM so it shuts down cleanly and writes its profile.
# 4. Snap-sync/bootstrap training (unless XONE_PGO_SNAP_SKIP=1): exports a snapshot of the
#    imported datadir at its proof block, pins that anchor, imports it into a fresh scratch
#    datadir (exercising streaming decode, manifest/pin verification, bulk state/trie install),
#    and runs check-db --json. If XONE_PGO_SNAP_CORPUS and XONE_PGO_SNAP_PINS are set, also
#    imports that external snapshot corpus into a separate scratch datadir and checks it.
# Raw profiles go to <profraw-dir>/train-%p-%m.profraw. Output of the workload is written to
# <profraw-dir>/train.log. Env: XONE_PGO_RPC_PORT (default 18545), XONE_PGO_RPC_ROUNDS (default 3),
# XONE_PGO_SNAP_SKIP (default 0), XONE_PGO_SNAP_CORPUS, XONE_PGO_SNAP_PINS, XONE_PGO_SNAP_NETWORK.
set -euo pipefail
cd "$(dirname "$0")/.."
bin=${1:?usage: ci/pgo-train.sh <instrumented-xone> <profraw-dir>}
prof=${2:?usage: ci/pgo-train.sh <instrumented-xone> <profraw-dir>}
bin=$(realpath "$bin")
mkdir -p "$prof"
prof=$(realpath "$prof")
pins=ci/pgo/training-inputs.sha256
port=${XONE_PGO_RPC_PORT:-18545}
rounds=${XONE_PGO_RPC_ROUNDS:-3}
snap_skip=${XONE_PGO_SNAP_SKIP:-0}
snap_corpus=${XONE_PGO_SNAP_CORPUS:-}
snap_pins=${XONE_PGO_SNAP_PINS:-}
snap_network=${XONE_PGO_SNAP_NETWORK:-}
if [ -n "$snap_corpus" ]; then
  [ -r "$snap_corpus" ] || { echo "pgo-train: XONE_PGO_SNAP_CORPUS is not readable: $snap_corpus" >&2; exit 2; }
  [ -n "$snap_pins" ] && [ -r "$snap_pins" ] || { echo "pgo-train: XONE_PGO_SNAP_CORPUS requires readable XONE_PGO_SNAP_PINS" >&2; exit 2; }
fi

awk '!/^#/ && NF == 4 && $1 == "blocks" { print $4 "  " $2 } !/^#/ && NF == 3 && $1 == "rpc" { print $3 "  " $2 }' "$pins" | sha256sum --quiet -c - || { echo "pgo-train: a pinned training input changed or $pins is malformed" >&2; exit 1; }
blocks=$(awk '$1 == "blocks" { print $2 }' "$pins")
network=$(awk '$1 == "blocks" { print $3 }' "$pins")
corpus=$(awk '$1 == "rpc" { print $2 }' "$pins")
[ -n "$blocks" ] && [ -n "$network" ] && [ -n "$corpus" ] || { echo "pgo-train: $pins needs a blocks line and an rpc line" >&2; exit 1; }

work=$(mktemp -d)
node_pid=
cleanup() {
  if [ -n "$node_pid" ] && kill -0 "$node_pid" 2>/dev/null; then
    kill -TERM "$node_pid" 2>/dev/null || true
    wait "$node_pid" 2>/dev/null || true
  fi
  rm -rf "$work"
}
trap cleanup EXIT

# Block vector -> concatenated block RLP, the block file format `xone import` reads.
python3 - "$blocks" "$work/blocks.rlp" <<'PY'
import gzip, json, sys
src, dst = sys.argv[1], sys.argv[2]
opener = gzip.open if src.endswith(".gz") else open
with opener(src, "rt") as f, open(dst, "wb") as out:
    for line in f:
        if line.strip():
            raw = json.loads(line)["raw"]
            out.write(bytes.fromhex(raw[2:] if raw.startswith("0x") else raw))
PY

export LLVM_PROFILE_FILE="$prof/train-%p-%m.profraw"
dd="$work/datadir"
log="$prof/train.log"
: > "$log"

echo "pgo-train: import $blocks (--$network)" | tee -a "$log"
"$bin" --"$network" --datadir "$dd" import "$work/blocks.rlp" 2>&1 | tee -a "$log"

echo "pgo-train: rpc corpus $corpus on 127.0.0.1:$port, $rounds rounds" | tee -a "$log"
"$bin" --"$network" --datadir "$dd" --http --http.addr 127.0.0.1 --http.port "$port" \
  --maxpeers 0 --nodiscover --nat none > "$work/node.log" 2>&1 &
node_pid=$!

XONE_PGO_PINS_OUT="$work/train.pins" python3 - "$corpus" "$port" "$rounds" "$node_pid" <<'PY' 2>&1 | tee -a "$log"
import json, os, sys, time, urllib.request
corpus, port, rounds, pid = sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), int(sys.argv[4])
pins_out = os.environ.get("XONE_PGO_PINS_OUT")
url = f"http://127.0.0.1:{port}"

def post(body):
    req = urllib.request.Request(url, data=body, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=30) as r:
        return json.loads(r.read())

probe = json.dumps({"jsonrpc": "2.0", "id": 0, "method": "eth_blockNumber", "params": []}).encode()
for _ in range(240):
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        sys.exit("pgo-train: the node stopped before it served RPC")
    try:
        head = post(probe)["result"]
        break
    except Exception:
        time.sleep(0.5)
else:
    sys.exit("pgo-train: RPC did not answer within 120 s")

requests = [l.strip().encode() for l in open(corpus) if l.strip() and not l.startswith("#")]
errors = 0
sent = 0
for _ in range(rounds):
    for body in requests:
        reply = post(body)
        sent += 1
        if "error" in reply:
            errors += 1
if pins_out:
    head_num = int(head, 16)
    pin_lines = []
    for cand in sorted({head_num, (head_num // 900) * 900} - {0}):
        q = json.dumps({"jsonrpc": "2.0", "id": 9000 + cand, "method": "eth_getBlockByNumber", "params": [hex(cand), False]}).encode()
        blk = post(q).get("result")
        if blk and blk.get("hash"):
            pin_lines.append(f"{cand} {blk['hash']}\n")
    with open(pins_out, "w") as pf:
        pf.writelines(pin_lines)
print(f"pgo-train: head {head}, sent {sent} requests, {errors} error replies")
if errors:
    sys.exit("pgo-train: the RPC corpus got error replies; the corpus or the imported range is wrong")
PY

kill -TERM "$node_pid"
wait "$node_pid" || true
node_pid=
cat "$work/node.log" >> "$log"

if [ "$snap_skip" != "1" ]; then
  echo "pgo-train: snap-sync/bootstrap training (export -> pinned import -> check-db)" | tee -a "$log"
  "$bin" --"$network" --datadir "$dd" snapshot export --out "$work/train.xsnap" 2>&1 | tee -a "$log"
  [ -s "$work/train.pins" ] || { echo "pgo-train: failed to record anchor pins for snapshot training" >&2; exit 1; }
  "$bin" --"$network" --datadir "$work/snap-dd" snapshot import --in "$work/train.xsnap" --pins "$work/train.pins" 2>&1 | tee -a "$log"
  "$bin" --"$network" --datadir "$work/snap-dd" check-db --json 2>&1 | tee -a "$log"
fi

if [ -n "$snap_corpus" ]; then
  corp_net=${snap_network:-$network}
  echo "pgo-train: external snap corpus $snap_corpus (--$corp_net)" | tee -a "$log"
  "$bin" --"$corp_net" --datadir "$work/snap-corpus-dd" snapshot import --in "$snap_corpus" --pins "$snap_pins" 2>&1 | tee -a "$log"
  "$bin" --"$corp_net" --datadir "$work/snap-corpus-dd" check-db --json 2>&1 | tee -a "$log"
fi

n=$(ls "$prof"/train-*.profraw 2>/dev/null | wc -l)
[ "$n" -gt 0 ] || { echo "pgo-train: no raw profile written to $prof" >&2; exit 1; }
echo "pgo-train: $n raw profiles in $prof"
