#!/bin/bash
# G4 mixed-client lab: one local loopback devnet (CHAIN_ID, default 5058: inside go-ethereum's 0x06 lab range 5051-5059 and 5150,
# used by no live network; epoch 90) with nine validators, one per client
# (seat 1 xOneRS, 2 go-ethereum, 3 XDPoSChain, 4 xOneTS, 5 xOnePy, 6 xOneGo, 7 xOneRattle, 8 xOneC, 9 xOneCZ) and one
# xOneRS full node running the epoch prover (seat "rpc"). Genesis: ../schedule.py (the 5150 ladder, epoch 90) plus
# rows.py (foundation-wallet rows, treasury funding, pqLeanSigConsensusBlock LEAN_ROW, default 1800). Never touches a live chain.
#
#   mixed.sh init    W             network, keys, genesis, leanSig keys and rotation calldata; binaries: bins.env
#   mixed.sh up      W [SEATS]     start seats (default: all); each seat's pid in W/pids/<seat>
#   mixed.sh stop    W SEAT...     SIGTERM by pid, SIGKILL after 30 s
#   mixed.sh restart W SEAT
#   mixed.sh down    W             stop every seat this lab started
# Checks: run.sh drives lab.py (every G4 check) and readback.py (each client's schedule as it reports it).
# Ports: p2p B+i, http B+100+i (i = seat index 0..9), B = PORT_BASE (11400; keep it below the
# host ephemeral range, which starts at 15000 here). Logs: W/<seat>.log. nice 19.
set -u
cmd=$1; W=$(realpath -m "$2"); shift 2
here=$(cd "$(dirname "$0")" && pwd); B=${PORT_BASE:-11400}; PERIOD=2; NID=${CHAIN_ID:-5058}
SEATS=(xoners geth xdc xonets xonepy xonego rattle xonec xonecz rpc)
mkdir -p "$W/pids"
idx() { local i; for i in "${!SEATS[@]}"; do [ "${SEATS[$i]}" = "$1" ] && echo "$i" && return; done; echo "unknown seat $1" >&2; exit 2; }
[ -f "$W/bins.env" ] && . "$W/bins.env"

launch() { # launch SEAT CMD...: start detached at nice 19, record the pid
  local s=$1; shift
  echo "$(date -u +%FT%TZ) start $s: $*" >> "$W/events.log"
  setsid nohup nice -n 19 "$@" >> "$W/$s.log" 2>&1 < /dev/null &
  echo $! > "$W/pids/$s"
}
start() { # start SEAT
  local s=$1 i; i=$(idx "$1"); local d=$W/seat/$s p=$((B + i)) h=$((B + 100 + i)) pw=$W/net/pq/password
  local key; key=$(cat "$d/pq-key" 2>/dev/null)
  "$here/clients.sh" "$s" "$W" "$d" "$p" "$h" "$key" "$pw" | {
    mapfile -t argv; [ ${#argv[@]} -gt 0 ] || { echo "no launch line for $s" >&2; return 1; }
    launch "$s" "${argv[@]}"; }
}
stop() {
  local p; p=$(cat "$W/pids/$1" 2>/dev/null) || return 0
  kill -- "$p" 2>/dev/null; for _ in $(seq 30); do kill -0 "$p" 2>/dev/null || break; sleep 1; done
  kill -0 "$p" 2>/dev/null && kill -KILL -- "$p"; rm -f "$W/pids/$1"
  echo "$(date -u +%FT%TZ) stop $1 (pid $p)" >> "$W/events.log"
}

case $cmd in
  init)
    set -e; mkdir -p "$W"
    [ -e "$W/net" ] && { echo "$W/net exists" >&2; exit 1; }
    # the binaries (the G4 leanSig builds); set XONE and XONETS_LIB for builds under other directories;
    # a newer build is swapped in by editing W/bins.env between runs
    BB=${BURN_BIN:?the directory of the client builds}; PY=${XONEPY_DIR:?an xOnePy source tree with its .venv}
    cat > "$W/bins.env" <<EOB
XONE=${XONE:-$BB/xoners-leansig/xone}
GETH=${GETH:-$BB/geth-leansig-9328e445d/geth}
XDC=${XDC:-$BB/XDC-leansig-68691ea17/XDC}
XONETS=${XONETS:-$BB/xonets-leansig-5f214da/xonets}
XONETS_LIB=${XONETS_LIB:-$BB/leansig-signer/libleansig_signer.so}
XONEPY=$PY/.venv/bin/xonepy
XONEPY_PY=$PY/.venv/bin/python
XONEPY_TOOLS=$PY
XONEPY_LIB=${XONEPY_LIB:-$BB/xonepy-leansig-9780298/libleansig_signer.so}
XONEGO=${XONEGO:-$BB/xonego-leansig-c1c89df9f/xonego}
RATTLE=${RATTLE:-$BB/xonerattle-leansig-2d832de/xonerattle}
XONEC=${XONEC:-$BB/xonec-leansig-4972c49/xonec}
XONECZ=${XONECZ:-$BB/xonecz-leansig-855a82c/xonec}
EOB
    . "$W/bins.env"; X=$XONE
    "$X" network init --out "$W/net" --masternodes 9 --period $PERIOD --chain-id $NID --base-port $B \
      --upgrades private-latest --pq --pq-v05 --treasury 0x7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e > "$W/init.out"
    python3 "$here/../schedule.py" "$W/net" $PERIOD > "$W/schedule.out"
    # the post-quantum frame account: 0x06 sender, new foundation wallet, funded by the treasury row at block 135
    ( umask 077; echo lab-account > "$W/acct.pw" )
    "$X" pq account-keygen --scheme mldsa65 --out "$W/acct.json" --password "$W/acct.pw" --lightkdf > /dev/null
    "$X" pq frame-address --key "$W/acct.json" --password "$W/acct.pw" --json > "$W/acct.addr.json"
    frame=$(grep -o '0x[0-9a-fA-F]\{40\}' "$W/acct.addr.json" | head -1)
    python3 "$here/rows.py" "$W/net" "$frame" "${LEAN_ROW:-1800}" >> "$W/schedule.out"
    pw=$(cat "$W/net/pq/password")
    for n in 1 2 3 4 5 6 7 8 9; do
      s=${SEATS[$((n - 1))]}; d=$W/seat/$s; mkdir -p "$d/data"
      cp "$W/net/node$n/validator.key" "$d/"; chmod 600 "$d/validator.key"
      a=$(cast wallet address --private-key "$(cat "$d/validator.key")" | tr 'A-F' 'a-f' | sed s/^0x//)
      echo "$a" > "$d/address"; echo "$W/net/pq/$a-seal.json" > "$d/pq-key"
      cast wallet import key --keystore-dir "$d" --private-key "$(cat "$d/validator.key")" --unsafe-password "$pw" > /dev/null
      chmod 600 "$d/key"; mkdir -p "$d/xone-boot"; cp "$W/net/node$n/data/"* "$d/data/"; cp "$W/net/node$n/data/"* "$d/xone-boot/"
      # one ML-DSA key per masternode, as the v0.5 registry 0x9b holds it: several clients sign every role with it
      for r in vote timeout; do cp "$W/net/pq/$a-seal.json" "$W/net/pq/$a-$r.json"; done
      python3 -c 'import json,sys; k=json.load(open(sys.argv[1])); k["address"]=sys.argv[2]; json.dump(k,open(sys.argv[3],"w"))' \
        "$d/key" "$a" "$d/key.json"; chmod 600 "$d/key.json"
    done
    # leanSig 0x0017 keys <addr>-leansig.json beside the seal keys and each seat's rotateCandidatePQ calldata (nonce 0:
    # a self-rotation does not bump it; the test re-checks it against the chain before sending)
    for n in 1 2 3 4 5 6 7 8 9; do d=$W/seat/${SEATS[$((n - 1))]}; a=$(cat "$d/address")
      nice -n 19 "$X" pq leansig-rotate --pq.keyfile "$W/net/pq/$a-seal.json" --password "$W/net/pq/password" --candidate "0x$a" \
        --chain-id $NID --nonce 0 --leaves-log2 ${LEAVES_LOG2:-17} > "$d/rotate.json" &
    done; wait
    mkdir -p "$W/seat/rpc/data"; cp "$W/net/static-nodes.json" "$W/seat/rpc/data/"
    # forks.json must carry the genesis hash and state root: read block 0 from a throwaway non-mining xOneRS
    t=$W/tmp-genesis; mkdir -p "$t"; hp=$((B + 199))
    "$X" --datadir "$t" --override.genesis "$W/net/genesis.json" --networkid $NID --port $((B + 99)) --nodiscover \
      --http --http.addr 127.0.0.1 --http.port $hp --ipcdisable > "$t/log" 2>&1 & tp=$!
    for _ in $(seq 60); do g0=$(cast block 0 --json --rpc-url http://127.0.0.1:$hp 2>/dev/null) && break; sleep 1; done
    kill -- "$tp"; wait "$tp" 2>/dev/null || true; rm -rf "$t"
    python3 "$here/forks.py" "$W/net" "$(jq -r .hash <<<"$g0")" "$(jq -r .stateRoot <<<"$g0")" >> "$W/schedule.out"
    "$here/clients.sh" init "$W"
    echo "init ok: $W" ;;
  up) if [ $# = 0 ]; then set -- "${SEATS[@]}"
         [ -e "$W/pids/guard" ] || { setsid nohup "$0" guard "$W" > /dev/null 2>&1 < /dev/null & echo $! > "$W/pids/guard"; }; fi
      for s in "$@"; do start "$s"; done ;;
  stop) for s in "$@"; do stop "$s"; done ;;
  restart) stop "$1"; sleep 2; start "$1" ;;
  down) for s in "${SEATS[@]}" joiner; do stop "$s"; done; [ "${GUARD_EXIT:-}" ] || stop guard ;;
  guard) # stop every seat when the lab passes CAP_GB (40) or the host disk reaches 90%; checks each minute
    while sleep 60; do
      used=$(du -sm "$W" | cut -f1); pc=$(df --output=pcent "$W" | tail -1 | tr -dc 0-9)
      if [ "$used" -gt $(( ${CAP_GB:-40} * 1024 )) ] || [ "$pc" -ge 90 ]; then
        echo "$(date -u +%FT%TZ) guard: lab ${used} MB, disk ${pc}%: down" >> "$W/events.log"; GUARD_EXIT=1 "$0" down "$W"; rm -f "$W/pids/guard"; exit 3; fi
    done ;;
  *) sed -n 2,13p "$0"; exit 2 ;;
esac
