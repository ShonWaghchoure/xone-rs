#!/bin/sh
# Regenerates conformance/vectors/evm/*.json from the geth-XDC oracle. Nothing is edited by hand.
# GETH_SRC: checkout of XDCIndia/go-ethereum at the commit in conformance/PIN.
#
# Provenance of what the files hold:
#   geth-XDC commit   conformance/PIN (6fc8e8c2088b7f18264f5663036669d04fa7becf when qnet was added),
#                     used unpatched.
#   mainnet, apothem, devnet, devnet551   geth's own params.
#   net2040           the config of crates/xone-chainspec/genesis/net2040.json.
#   qnet (chain 5051) the "config" of crates/xone-chainspec/genesis/qnet.json with its fork rows
#                     replaced by the "blocks" table of crates/xone-chainspec/genesis/qnet-forks.json
#                     (the fork table xOneRS loads for QNet). The reset table has SHA-256
#                     91f9e8423d9f99f4c1082bb80658ae07024daf10a63a0aa4673dee3b38b8f950.
#                     Also sample the genesis pqBlock (5400) and both neighbours.
#                     The oracle supplies classical precompiles only. The Rust test checks
#                     the five QNet verifiers against independent literals.
# Rerun after any change to PIN or to one of those files; `git diff` must then be empty.
set -eu
: "${GETH_SRC:?set GETH_SRC to the geth-XDC checkout}"
here=$(cd "$(dirname "$0")" && pwd)
w=$(mktemp -d)
trap 'rm -rf "$w"' EXIT
printf 'go 1.25.0\n\nuse (\n\t%s\n\t%s\n)\n' "$here" "$GETH_SRC" > "$w/go.work"
export GOWORK="$w/go.work" GOTOOLCHAIN=local GOFLAGS=
cd "$here"
pin=$(tr -d '[:space:]' < ../../../PIN)
go run . precompiles "$pin" > ../precompiles.json
go run . rules "$pin" > ../rules.json
go run . touch "$pin" > ../static_call_touch.json
