#!/bin/bash
# Poseidon2 switch lab: an xOneRS-only loopback devnet (chain 5059, epoch 90, period 2 s, 3 masternodes) that switches consensus
# from leanSig 0x0017 to 0x0018 (WP v0.6 as written, Poseidon2) at pqLeanSigP2ConsensusBlock. Never touches a live chain.
#   run.sh init XONE W [SWITCH]   network (--pq-v06-native --devnet --leansig-p2-switch SWITCH, default 360), keystores
#   run.sh up   XONE W            start the masternodes (pids in W/pids)
#   run.sh check W                tip, the 0x0018 activation record of each node, and the block hashes every node agrees on
#   run.sh down W                 stop them (SIGTERM by pid)
# Each seat holds its 0x0017 key (primary) and its 0x0018 key (backup) from genesis; an epoch counts only the key of its
# scheme, so the switch needs no transaction. A fourth node (node4) follows without mining: the ADR-010 fence of a
# signer opens only with 3 peers. Ports: p2p B+i, http B+100+i (B = PORT_BASE, 11800). nice 19.
set -u
cmd=$1; shift
case $cmd in
  init)
    set -e; X=$1; W=$(realpath -m "$2"); SW=${3:-360}; B=${PORT_BASE:-11800}
    [ -e "$W/net" ] && { echo "$W/net exists" >&2; exit 1; }
    mkdir -p "$W"
    "$X" network init --out "$W/net" --masternodes 3 --period 2 --chain-id 5059 --base-port $B \
      --upgrades private-latest --pq-v06-native --devnet --leaves-log2 17 --lightkdf \
      --treasury 0x7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e --leansig-p2-switch "$SW" > "$W/init.out"
    # the first V2 block (91) carries the empty switch QC; a sidecar row on it fails its quorum check and the lab
    # stalls there, so the sidecar row starts one block later (lab only; see the Poseidon2 switch lab notes)
    jq '.config.pqV06SidecarBlock = 92' "$W/net/genesis.json" > "$W/net/genesis.tmp" && mv "$W/net/genesis.tmp" "$W/net/genesis.json"
    for k in 1 2 3; do
      "$X" account import "$W/net/node$k/validator.key" --keydir "$W/net/node$k/ks" \
        --password "$W/net/pq/password" --lightkdf > /dev/null
    done
    echo "init ok: $W" ;;
  up)
    X=$1; W=$(realpath -m "$2"); B=${PORT_BASE:-11800}; mkdir -p "$W/pids" "$W/net/node4/data"
    cp "$W/net/static-nodes.json" "$W/net/node4/data/"
    setsid nohup nice -n 19 "$X" --datadir "$W/net/node4/data" --override.genesis "$W/net/genesis.json" \
      --chainspec "$W/net/forks.json" --networkid 5059 --port $((B + 3)) --nodiscover --http --http.addr 127.0.0.1 \
      --http.port $((B + 103)) --authrpc.port $((B + 403)) --ipcdisable >> "$W/node4.log" 2>&1 < /dev/null &
    echo $! > "$W/pids/node4"
    for k in 1 2 3; do
      ks=$(ls "$W/net/node$k/ks"/* | head -1)
      setsid nohup nice -n 19 "$X" --config "$W/net/node$k/config.toml" --mine --keystore "$ks" \
        --password "$W/net/pq/password" >> "$W/node$k.log" 2>&1 < /dev/null &
      echo $! > "$W/pids/node$k"
    done ;;
  check)
    W=$(realpath -m "$1"); B=${PORT_BASE:-11800}
    rpc() { curl -s -m 5 -H 'content-type: application/json' --data "$2" "http://127.0.0.1:$((B + 100 + $1 - 1))"; }
    for k in 1 2 3 4; do
      tip=$(rpc $k '{"jsonrpc":"2.0","id":1,"method":"eth_blockNumber","params":[]}' | jq -r .result)
      echo "node$k tip $((tip)) p2-origin $(cat "$W/net/node$k/data/xone/pq-keys/leansig-p2-origin.json" 2>/dev/null || echo none)"
    done
    for n in ${BLOCKS:-0x168 0x1a4 0x1c2}; do
      echo "block $((n)): $(for k in 1 2 3 4; do rpc $k "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"eth_getBlockByNumber\",\"params\":[\"$n\",false]}" | jq -r '.result.hash // "none"'; done | sort -u | tr '\n' ' ')"
    done ;;
  down)
    W=$(realpath -m "$1")
    for f in "$W"/pids/*; do p=$(cat "$f"); kill -- "$p" 2>/dev/null; rm -f "$f"; done ;;
  *) sed -n 2,9p "$0"; exit 2 ;;
esac
