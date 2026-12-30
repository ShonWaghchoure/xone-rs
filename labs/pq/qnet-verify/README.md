# qnet-verify (lab tool)

A lab tool, not part of the node. It lives in the `pq-lab` crate, and `bin/xone` does not depend on it (`labs/pq/tests/no_ship.rs`). It makes no performance or security claim.

For QNet (chain 5051) blocks with inline hybrid signatures, it checks the ML-DSA-65 half of the block seal and of each QC signature in the header's extra data. It uses only public data from read-only JSON-RPC calls. It holds no private key and needs none.

## Usage

For a reproducible check, run the saved [reset capture](../testdata/qnet-verify/reset-20953.json)
from the repository root. Block 20,953 belongs to an earlier genesis.

```sh
cargo build --locked -p pq-lab --bin qnet-verify
target/debug/qnet-verify --fixture labs/pq/testdata/qnet-verify/reset-20953.json
```

If you set `CARGO_TARGET_DIR`, use that directory in place of `target`.

For RPC reads, choose a block with version 2 `extraData`, hybrid signatures and registry state
available at the relevant gap blocks. The [current QNet schedule](../../../crates/xone-chainspec/genesis/qnet.json)
switches to [version 3](../../../spec/consensus/pq-v06-block-format.md) at block 16,200.
From that block the seal and QC signatures are in a sidecar. The [decoder](verify.rs) stops
before checking them. A version error gives no verdict on signature validity.

```sh
qnet-verify --rpc URL BLOCK [BLOCK ...]
qnet-verify --rpc URL --capture FILE BLOCK  # save one block and the registry reads
qnet-verify --rpc URL --last 10             # requires ten supported blocks at the tip
```

See the [QNet run record](../../../docs/ops/qnet-run-record.md) for observed headers and RPC limits.

Exit code: 0 when every block passes; 1 when a block fails a check or cannot be read; 2 for a usage error or an unreadable fixture.

RPC methods used: `eth_chainId`, `eth_blockNumber`, `eth_getBlockByNumber` and `eth_getStorageAt` (registry address `0x…009b`). Calls are sequential, at least 400 ms apart, with at most 4 storage reads per batch. On HTTP 429 the tool waits and tries again. The first block of an epoch takes a few hundred storage reads (six record slots and 61 public key words per candidate); later blocks of the same epoch reuse them.

## What it checks

The format is in `spec/consensus/pq-votes-qc-tc.md`, sections 3, 3.1, 4 and 6. The tool independently decodes headers, builds signed messages and reads the [candidate registry](../../../spec/consensus/pq-registry-a1.md) at the gap block. ML-DSA-65 is checked with the `fips204` crate (the node uses `ml-dsa`). ECDSA recovery uses `k256` (the node uses libsecp256k1).

- Live RPC requires chain id 5051 and the full block zero hash in the [QNet fork table](../../../crates/xone-chainspec/genesis/qnet-forks.json) (`0x49c4c492…`). Two earlier chains are accepted only for offline fixtures. The `0x71de9583…` reset used the candidate registry at `0x…009b`. The `0xcffb1130…` chain used separate role keys at `0x…5051`.
- The header hash: `keccak256(rlp(header))` equals the block hash, so the fields that feed the seal hash are the block's own.
- Seal: the length is 3,374 bytes. The ECDSA half (low-S, `v` 0 or 1) recovers the signer over `keccak256(M')`, and the signer is the `miner` and a masternode of the epoch. The ML-DSA-65 half verifies over `M'` against the signer's registered seal key in the registry.
- QC: the extra data decodes strictly. The QC certifies the parent block, and its gap number is the gap block of the parent's epoch. For each signature, the ECDSA half recovers a masternode and the ML-DSA-65 half verifies against that signer's registered vote key. The distinct signers meet the 0.667 threshold.
- On reset QNet the seal and vote roles share one candidate key. A pending key takes precedence from its activation epoch. Retired candidates have no valid key. The tool reads keys from the registry storage at the post-state of the epoch's gap block, for the registry epoch `switch_block / 900`. The epoch-switch block is found from the rounds in the extra data. The masternodes come from its `validators` field.

This lab check requires both signature halves. It rejects classical-only and PQ-only signatures, even when [Stage 4 consensus](../../../crates/xone-consensus/src/v2/hybrid.rs) permits a PQ-only signature.

## What it does not check

- Anything that the RPC endpoint itself supplies: the tool trusts the endpoint for block contents, state and the masternode list. It does not check the state root, the chain of parent hashes back to genesis, or that the block is canonical.
- Timeout certificates, single votes and timeouts sent between peers: these are not in the header.
- Transactions, receipts, rewards and penalties.
- That the registry keys were registered under the contract's rules: the tool reads the stored keys as they are.
- Epochs before `pqConsensusBlock` (6,300 for both candidate-registry chains, 2,700 for the role-key chain), which are classical, and chains other than QNet. The constants are QNet's: epoch 900, gap 450, threshold 0.667.
- Header fields it does not hash (for example a block access list hash): such a block is refused, not guessed.

## Test

`cargo test -p pq-lab --test qnet_verify` checks two public RPC captures offline. The [reset capture](../testdata/qnet-verify/reset-20953.json) covers block 20,953 and gap 19,350. The [historical capture](../testdata/qnet-verify/block.json) covers block 28,059 before the reset. Both pass. One flipped bit in the ML-DSA-65 half of the seal, or of a QC signature, fails with `ML-DSA-65 half does NOT verify`.
