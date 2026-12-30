#!/bin/bash
# The chain 5150 early all-forks gauntlet (T1..T8) on a LOCAL loopback devnet, one host.
# 4 validators + 1 RPC node (+ a snap-sync joiner made by T3), chain id 5152, epoch 90, every WP v0.5 and v0.6 row
# early (schedule.py). Needs a `--features pq-devnet,rlpx-pq` build. Never touches a live chain.
#
#   gauntlet.sh run     WORKDIR XONE_BIN [PERIOD]   init, start, run every case, stop, print the table (WORKDIR is kept)
#   gauntlet.sh init|up|down|restart|clean ...      the steps alone (restart WORKDIR NAME is used by T2/T3)
# Results: WORKDIR/results.json and WORKDIR/results.md. Ports B+i (p2p), B+100+i (http), B+200+i (metrics), B=14300.
# Environment: SOAK_EPOCHS (T1, default 10), CAP_GB (disk guard, default 10), SKIP_CARGO=1 (skip the component tests).
# Every process is started with its pid in WORKDIR/pids/NAME and stopped by that pid only (never pkill).
set -u
cmd=$1; W=$(realpath -m "$2"); here=$(cd "$(dirname "$0")" && pwd); B=${PORT_BASE:-14300}
X=${3:-}; PERIOD=${4:-2}
mkdir -p "$W/pids"

start() { # start NAME INDEX MINE(0|1) [extra flags]
  local name=$1 i=$2 mine=$3; shift 3
  local d=$W/net/$name; local m=()
  [ "$mine" = 1 ] && m=(--mine --miner.coldstart --keystore "$d/key" --password "$W/net/pq/password" --mine.pq-key "$(cat "$d/pq-key")")
  setsid nohup "$W/xone" --datadir "$d/data" --override.genesis "$W/net/genesis.json" --networkid 5152 --port $((B + i)) \
    --nodiscover --nat extip:127.0.0.1 --maxpeers 12 --http --http.addr 127.0.0.1 --http.port $((B + 100 + i)) \
    --http.api eth,net,web3,admin,debug,XDPoS,txpool --metrics --metrics.port $((B + 200 + i)) --ipcdisable --rpc.txfeecap 0 \
    "${m[@]}" "$@" >> "$W/$name.log" 2>&1 < /dev/null &
  echo $! > "$W/pids/$name"
}
stop() { # stop NAME: SIGTERM its pid, SIGKILL after 30 s
  local p; p=$(cat "$W/pids/$1" 2>/dev/null) || return 0
  kill "$p" 2>/dev/null; for _ in $(seq 30); do kill -0 "$p" 2>/dev/null || break; sleep 1; done
  kill -0 "$p" 2>/dev/null && kill -KILL "$p"; rm -f "$W/pids/$1"
}
idx() { case $1 in node[1-4]) echo $(( ${1#node} - 1 ));; rpc) echo 4;; joiner) echo 5;; esac; }

case $cmd in
  init)
    set -e; mkdir -p "$W"; cp "$X" "$W/xone"
    "$W/xone" network init --out "$W/net" --masternodes 4 --period "$PERIOD" --chain-id 5152 --base-port $B \
      --upgrades private-latest --pq --pq-v05 --treasury 0x7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e > "$W/init.out"
    python3 "$here/schedule.py" "$W/net" "$PERIOD" > "$W/schedule.out"
    pw=$(cat "$W/net/pq/password")
    for n in 1 2 3 4; do
      d=$W/net/node$n
      cast wallet import key --keystore-dir "$d" --private-key "$(cat "$d/validator.key")" --unsafe-password "$pw" > /dev/null
      chmod 600 "$d/key"; a=$(cast wallet address --private-key "$(cat "$d/validator.key")" | tr 'A-F' 'a-f' | sed s/^0x//)
      echo "$W/net/pq/$a-seal.json" > "$d/pq-key"; mkdir -p "$d/data"; cp "$W/net/static-nodes.json" "$d/data/"
    done
    mkdir -p "$W/net/rpc/data" "$W/net/joiner/data"; cp "$W/net/static-nodes.json" "$W/net/rpc/data/"; cp "$W/net/static-nodes.json" "$W/net/joiner/data/"
    # T4: a post-quantum account key, its frame address, funded by the dev account while classical transfers still pass
    ( umask 077; echo gauntlet-account > "$W/acct.pw" )
    "$W/xone" pq account-keygen --scheme mldsa65 --out "$W/acct.json" --password "$W/acct.pw" --lightkdf > /dev/null
    "$W/xone" pq frame-address --key "$W/acct.json" --password "$W/acct.pw" --json > "$W/acct.addr.json"
    echo "init ok: $W" ;;
  up)
    for n in 1 2 3 4; do start node$n $((n - 1)) 1; done
    start rpc 4 0; echo "$(date -u +%FT%TZ) up" >> "$W/events.log" ;;
  restart) stop "$3"; sleep 2; if [ "$3" = rpc ]; then start rpc 4 0; else start "$3" "$(idx "$3")" 1; fi ;;
  joiner) # joiner up|down: a fresh non-mining snap-sync node (T3)
    case ${3:-} in up) rm -rf "$W/net/joiner/data/chaindata"; start joiner 5 0 --syncmode snap;; down) stop joiner;; esac ;;
  down) for n in node1 node2 node3 node4 rpc joiner; do stop $n; done; echo "$(date -u +%FT%TZ) down" >> "$W/events.log" ;;
  clean) ls "$W"/pids/* >/dev/null 2>&1 && { echo "nodes still running: down first" >&2; exit 1; }; rm -rf "$W" ;;
  run)
    "$0" init "$W" "$X" "$PERIOD" || exit 1
    "$0" up "$W"
    trap '"$0" down "$W"' EXIT
    CAP_GB=${CAP_GB:-10} python3 "$here/cases.py" "$W" "$B" "$PERIOD" "$here" ;;
  *) sed -n 2,12p "$0"; exit 2 ;;
esac
