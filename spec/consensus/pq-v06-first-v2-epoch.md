# WP v0.6: leanSig from the first XDPoS v2 block (`pqV06NativeBlock`)

Status: devnet only. Follow-up to the initial leanSig v0.6 implementation. Vectors: `spec/pq/vectors/first_v2_epoch_v06.json`.

## Why

A client takes the key set of an epoch from the post-state of its gap block, and only when that gap
block is above the V2 switch block. The first V2 epoch (opened by block `switch + 1`) has its gap
block (`switch - gap`) inside the V1 segment, so it stayed ECDSA. A chain that starts at v0.6 needs
leanSig `0x0017` from its first V2 block.

## The row

One genesis `config` row, `pqV06NativeBlock = S`, where `S` is the V2 switch block (a multiple of the
epoch length, above the gap). It replaces every `pqV05Stage*Block` row and the rows
`pqConsensusBlock` and `pqLeanSigConsensusBlock`. A genesis that has it and any `pqV05Stage*Block`
row (or `pqDevnet`, or a consensus row other than `S`) is refused. Chain ids 50 and 51 refuse it.
A client reports it in its schedule read-back and never ignores it.

The loader derives these rows:

| row | value |
| --- | --- |
| Stage 1 (registry hooks, gap commit) | 1 |
| Stage 2 and `pqConsensusBlock` | `S` |
| `pqLeanSigConsensusBlock` | `S` |
| Stage 3 (ECDSA freeze) | `S + 1` |

## Rules

1. First-epoch keys. The epoch opened by block `S + 1` takes its key set from the post-state of block
   `S - gap`, read from `PQRegistry` exactly as for a later epoch. Its masternode set is the V1
   checkpoint set. `keys_required(gap)` is true for `gap = S - gap_len` on such a chain.
2. Gap commit. The gap-block key commit runs at block `S - gap_len` (inside V1), so `pqKeysRoot[1]`
   exists. The gap pool of that block is recorded like any gap pool.
3. Leaf rule unchanged: r0 = (round of the QC in block `S + 1`) + 1 = 1. Block `S + 1` is sealed at
   leaf 1 (`1 + 4 * (round - r0) + msg_type`, seal = type 0). The V2 switch block `S` is the last V1
   block: it has no QC, names no r0, and is not a leanSig seal. Block `S + 1` names its own r0.
4. The timeout of round 1 (signed before block `S + 1` exists) uses r0 = 1: a node whose tip is the
   switch block publishes r0 = 0 + 1.
5. The V2 switch block is round 0 (its child's QC has no signers). The sidecar and the seal proof
   start with block `S + 1`: its leanSig seal travels in the sidecar like every later seal (a
   leanSig seal is never carried in the header). Its QC is for the switch block (round 0): the
   sidecar has no QC signatures and the quorum count is skipped for exactly that QC (number `S`,
   round 0). Every QC signature from block `S + 2` on is a bare leanSig signature.

## Genesis generator

`xone network init --pq-v06-native --devnet --first-v2` (epoch 90, gap 45) or without `--devnet`
(epoch 900, gap 450) writes such a genesis: leanSig keys of every masternode in `PQRegistry`
(effective from registry epoch 0, proof of possession at leaf 0), funded post-quantum frame accounts,
the CREATE2 deployer and the frame verifier, `pqV06SidecarBlock` and `pqV06SealProofBlock` at `S + 1`.

## What a client must do

See the vectors file: parse and derive the row, refuse the combinations above, load the keys of the
first V2 epoch at the V1 gap block, run the gap commit and the registry hooks from block 1, and let
block `S + 1` name its own r0.
