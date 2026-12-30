#!/bin/bash
# Per-client launch lines of the G4 mixed lab (mixed.sh calls this).
#   clients.sh SEAT W SEATDIR P2P HTTP PQKEY PWFILE   print the seat's argv, one word per line
#   clients.sh init W                                 per-client preparation (datadir init, key formats)
# Binaries: W/bins.env (edit it to swap in a newer build). Every node: loopback, no discovery, the nine validator
# enodes of net/static-nodes.json as static peers (each client keeps the seat's nodekey, so those enodes hold).
#
# Where each client reads its schedule (the schedule read-back lesson; checked by readback.py):
#   xOneRS, go-ethereum, XDPoSChain, xOneTS, xOnePy, xOneC, xOneCZ: the genesis config only
#   xOneGo: pq* rows from the genesis; base rows, XDPoS, V2 configs and the foundation wallet rows from forks.json
#   xOneRattle: pq* and foundation wallet rows from the genesis; base rows, XDPoS and V2 configs from forks.json
# so mixed.sh writes every row to both files (forks.py) and readback.py compares what each node reports.
set -u
s=$1; W=$2
. "$W/bins.env"
NET=$W/net; NID=$(jq .config.chainId "$NET/genesis.json")
static() { python3 -c 'import json,sys; print(",".join(json.load(open(sys.argv[1]))))' "$NET/static-nodes.json"; }

if [ "$s" = init ]; then
  set -e; pw=$NET/pq/password
  for c in geth xdc; do d=$W/seat/$c; b=$GETH; [ $c = xdc ] && b=$XDC
    "$b" init --datadir "$d/data" "$NET/genesis.json" > "$d/init.log" 2>&1
    mkdir -p "$d/ks"; cp "$d/key.json" "$d/ks/"; chmod 600 "$d/ks/key.json"
    printf '[Node.P2P]\nStaticNodes = [%s]\n' "$(python3 -c 'import json,sys; print(",".join(json.dumps(e) for e in json.load(open(sys.argv[1]))))' "$NET/static-nodes.json")" > "$d/static.toml"
  done
  # xOnePy reads an xone-pq-1 ML-DSA file
  d=$W/seat/xonepy; a=$(cat "$d/address")
  "$XONEPY_PY" "$XONEPY_TOOLS/pq_devnet.py" convert "$NET/pq/$a-seal.json" "$pw" "$d/pq1.json" > /dev/null
  chmod 600 "$d/pq1.json"
  # xOneRattle runs the custom chain in its "qnet" slot: a chainspec dir with this forks.json
  # (it refuses the foundation wallet rows in the table and reads them from the genesis)
  mkdir -p "$W/seat/rattle/cs"
  python3 -c 'import json,sys; f=json.load(open(sys.argv[1])); [(n["xdpos"].pop("newFoundationWalletAddr", None), n["blocks"].pop("tipFoundationWalletBlock", None)) for n in f["networks"].values()]; json.dump(f, open(sys.argv[2], "w"), indent=1)' \
    "$NET/forks.json" "$W/seat/rattle/cs/qnet-forks.json"
  for c in "$W"/seat/*/data/nodekey; do chmod 600 "$c"; done
  exit 0
fi

d=$3 p=$4 h=$5 key=$6 pw=$7
a=$(cat "$d/address" 2>/dev/null); lean=${key%-seal.json}-leansig.json
o() { printf '%s\n' "$@"; }
xone_common() { # xone_common DATADIR
  o "$XONE" --datadir "$1" --override.genesis "$NET/genesis.json" --networkid $NID --port "$p" \
    --nodiscover --nat extip:127.0.0.1 --maxpeers 25 --rlpx.pq compat --http --http.addr 127.0.0.1 --http.port "$h" \
    --http.api eth,net,web3,admin,debug,XDPoS,txpool --ipcdisable --rpc.txfeecap 0 \
    --rpc.bucket.rate 1000000 --rpc.bucket.burst 1000000 --rpc.bucket.global.rate 1000000 --rpc.bucket.global.burst 1000000
}
# XONE_SEATS="geth xdc ...": those seats run an xOneRS validator on their key (datadir SEATDIR/xone-boot).
case " ${XONE_SEATS:-} " in *" $s "*) [ "$s" != rpc ] && s=xoners-boot;; esac
case $s in
  xoners)      xone_common "$d/data"; o --mine --miner.coldstart --keystore "$d/key" --password "$pw" --mine.pq-key "$key" ;;
  xoners-boot) xone_common "$d/xone-boot"; o --mine --miner.coldstart --keystore "$d/key" --password "$pw" --mine.pq-key "$key" ;;
  rpc)         xone_common "$d/data"; o --pq.epoch-prover ;;
  geth) o "$GETH" --datadir "$d/data" --nodekey "$d/data/nodekey" --networkid $NID --port "$p" --nodiscover --nat extip:127.0.0.1 \
          --maxpeers 25 --rlpx.pq compat --syncmode full --gcmode archive --http --http.addr 127.0.0.1 --http.port "$h" \
          --http.api eth,net,web3,admin,XDPoS,txpool,debug --authrpc.port $((p + 300)) --ipcdisable --config "$d/static.toml" \
          --keystore "$d/ks" --mine --miner.etherbase "0x$a" --unlock "0x$a" --password "$pw" \
          --pq.keyfile "$key" --pq.leansig-keyfile "$lean" --pq.password "$pw" --safety.min-round 0 --miner.gaslimit 420000000 --verbosity 3 ;;
  xdc)  o "$XDC" --datadir "$d/data" --nodekey "$d/data/nodekey" --networkid $NID --port "$p" --nodiscover --nat extip:127.0.0.1 \
          --maxpeers 25 --rlpx.pq compat --syncmode full --gcmode archive --http --http-addr 127.0.0.1 --http-port "$h" \
          --http-api eth,net,web3,admin,XDPoS,txpool,debug --ipcdisable --config "$d/static.toml" \
          --keystore "$d/ks" --mine --miner-etherbase "0x$a" --unlock "0x$a" --password "$pw" \
          --pq.keyfile "$key" --pq.leansig.keyfile "$lean" --pq.password "$pw" --safety.min-round 0 --miner-gaslimit 420000000 --verbosity 3 ;;
  xonets) o env XONETS_LEANSIG_LIB="${XONETS_LIB:-$(dirname "$XONETS")/libleansig_signer.so}" "$XONETS" --datadir "$d/data" \
          --override.genesis "$NET/genesis.json" --networkid $NID --port "$p" --nodiscover --bootnodes= --staticnodes "$(static)" \
          --rlpx.pq compat --http --http.addr 127.0.0.1 --http.port "$h" --http.api eth,net,admin,XDPoS \
          --mine --keystore "$d/key.json" --password "$pw" --miner.etherbase "0x$a" \
          --pq.keyfile.seal "$key" --pq.keyfile.vote "$key" --pq.keyfile.timeout "$key" --pq.keyfile.leansig "$lean" \
          --pq.password "$pw" --safety.min-round 0 --verbosity 3 ;;
  xonepy) o env XONE_LEANSIG_SIGNER_LIB="$XONEPY_LIB" "$XONEPY" --datadir "$d/data" --override.genesis "$NET/genesis.json" \
          --networkid $NID --port "$p" --nodiscover --bootnodes= --staticnodes="$(static)" --nat extip:127.0.0.1 --maxpeers 25 \
          --rlpx.pq compat --http --http.addr 127.0.0.1 --http.port "$h" --http.api eth,net,XDPoS,admin --ipcdisable \
          --datadir.minfreedisk 20480 --mine --keystore "$d/key.json" --password "$pw" --pq.keyfile "$d/pq1.json" \
          --pq.leansig-keyfile "$lean" --pq.password "$pw" --safety.min-round 0 --miner.gaslimit 420000000 ;;
  xonego) o "$XONEGO" start --override.genesis "$NET/genesis.json" --chainspec "$NET/forks.json" --networkid $NID \
          --datadir "$d/data" --port "$p" --nodiscover --rlpx.pq compat --maxpeers 25 --staticnodes "$(static)" \
          --mine --keystore "$d/key.json" --password "$pw" --pq.keyfile "$key" --pq.leansig-keyfile "$lean" --verbosity 3 ;;
  rattle) o "$RATTLE" --network qnet --chainspec.dir "$d/cs" --override.genesis "$NET/genesis.json" --networkid $NID \
          --datadir "$d/data" --port "$p" --authrpc.port $((p + 300)) --nodiscover --maxpeers 25 --trustednodes "$(static)" \
          --bootnodes "$(static)" --rlpx.pq compat --http --http.addr 127.0.0.1 --http.port "$h" --http.api eth,net,admin,XDPoS \
          --mine --keystore "$d/key.json" --password "$pw" --pq.keystore "$key" --pq.leansig.keystore "$lean" \
          --safety.min-round 0 --verbosity 3 --log.format text ;;
  xonec|xonecz) b=$XONEC; [ $s = xonecz ] && b=$XONECZ
        o "$b" --override.genesis "$NET/genesis.json" --datadir "$d/data" --networkid $NID --port "$p" --nodiscover \
          --bootnodes "$(static)" --trustednodes "$(static)" --maxpeers 25 --rlpx.pq compat --http --http.addr 127.0.0.1 \
          --http.port "$h" --http.api eth,net,xdpos --mine --keystore "$d/key.json" --password "$pw" --pq.keyfile "$key" \
          --pq.password "$pw" --pq.keyfile.leansig "$lean" --safety.min-round 0 ;;
  *) echo "unknown seat $s" >&2; exit 1 ;;
esac
