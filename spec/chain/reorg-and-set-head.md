# Reorg by unwind, the committed-block floor, and `set-head`

## Rule

**Reorg.** When fork choice says reorg to block `N` (executed and already stored as a side block):

1. Walk both branches to their common ancestor: bring the longer branch to the height of the other, then step both back until the hashes meet. A missing header is `InvalidOldChain` / `InvalidNewChain`.
2. **Floor.** If the common ancestor is below the latest committed V2 block and the old branch holds that block, refuse with `stop reorg` (typed: `ReorgError::BelowCommitted`). Nothing changes: the block stays a side block, head, index and state stay. A common ancestor equal to the committed block is allowed. The two cases geth only logs as "Impossible reorg" (the old branch has another hash at the committed number; the ancestor is at the committed number with another hash) are `FloorInconsistent` errors here, because the floor is persisted and such a state is a corrupt store.
3. Unwind the old branch to the ancestor in **one atomic step** (ADR-005 section 8, U1-U5: state through the changesets, receipts and segment tails, canonical index, consensus rows, one generation). The unwound blocks stay as side blocks with their state diffs, so the branch can be adopted again.
4. Commit the blocks of the new branch in order, each one a generation (ADR-005 S1-S7). The last one is the new head. A crash between two steps leaves a consistent head (the ancestor or a block of the new branch); `resume.md`.

**Committed floor.** The committed V2 block is the highest block the 3-chain rule committed (`commitBlocks`): when a QC certifies `B` of round `r`, with parent round `r-1` and grandparent round `r-2`, the grandparent is committed; never twice, never lower. The rule is `xone_consensus::v2::commit::commit_blocks`. It is applied to the QC of every block that becomes canonical, and the result is written in the same transaction as the block (`Store::commit_block(rec, committed)`), so it survives a restart. geth keeps it in memory (`highestCommitBlock`) and restarts at nil; the floor here is stricter. A QC whose blocks the store does not hold (a store that starts at an anchor) commits nothing, as geth's `commitBlocks` error does not stop the block.

**A peer's branch (`Core::adopt`) and a certified sibling (`Core::adopt_sibling`).** Our blocks are taken off in one step, then the new blocks are imported. If one fails, the imported ones become side blocks, a stored sibling stays stored, and our blocks are imported back. Blocks that the branch itself committed stay the head. `Core::refusal` says whose fault the error is:

- *Early*: a block time at most 30 s after our clock (`FUTURE_WINDOW`). No penalty. A branch that already ends above our head without its early block is adopted, and that block waits in the queue of early blocks. Otherwise the branch waits, up to its first block above our head, and nothing is unwound: one branch per peer, at most 4 and 20 MiB together. The first header must pass every rule but the clock. When due, the branch is judged like any other, so an invalid one is penalised then.
- *Local*: a store, history or race error of this node. No penalty; the same branch is not asked for again for 4 s.
- *Block*: everything else. The branch is refused and the peer set aside for 60 s.

**`set-head N`.** Rewinds to `N`: state, receipts, canonical index and consensus rows in one atomic step (the same unwind as a reorg). The blocks above `N` are **deleted** (geth `delFn`), so importing them again executes them again and must give the same roots. The consensus caches are then dropped (`InvalidateCaches`). `N == head` is a no-op. Refused with a typed error: `N` above the head; `N` below the committed block; no state retained at `N`.

Differences from geth, all refusals: geth's `SetHead` has no committed floor (the in-memory floor is nil after a restart, and the operator rewinds as far as needed) and rewinds below the target to the nearest block with state; xOne refuses both. The one exception is the operator command below.

**`xone db unwind --below-committed`.** An operator may rewind a stopped datadir below the committed block. Without the flag the refusal stands, and no peer path or RPC reaches it. Everything `N` needs is checked before the first write: headers, bodies, receipts, changesets and gap pools inside the consensus windows, `N` not below the V2 switch block, and the state root of `N`. A refusal names the lowest reachable block. The committed block becomes the one `commit_blocks` gives for the canonical chain up to `N`, and is written in the same transaction as the head; engine safe and finalized tags above `N` go in that transaction too. A crash leaves the old head or `N`. The signer safety record is not touched, so a validator does not sign again in a round it already signed. The stored highest QC and TC (`producer/syncinfo.rlp`) are not touched: a QC of a removed block fails the epoch lookup at the start and is not used until that block is back, so the machine starts from the QC in the header of `N`. The stored TC does not name a block: when it verifies, the machine starts in the round after it, and the file keeps both until the node gets newer ones. On WP v0.6 that QC has no signatures in the header. The start takes them from the kept sidecar of `N`, checked against that header; without that file the validator seals nothing until it gets a signed QC. A QC only sets the round and the parent: each signature still goes through the safety record, so this cannot make the validator sign a round twice. **Limit.** After such a rewind a network can go on from `N` only if a quorum of the committee of `N + 1` has signed nothing past the round of `N` (no vote, timeout or lock); it then replaces blocks that were committed. If the same committee certified `N + 1` before, quorum intersection rules that out. The records of the validators that signed refuse votes and timeouts in the old rounds, and their lock refuses a block that does not extend it, so the network continues only with the removed blocks. The WP v0.6 sidecar files in `<datadir>/xone/pq-sidecars` are not touched either: they are keyed by block hash, checked against that header and served only for a canonical block or a sibling of the head, and the first epoch prune of a non-archive node drops those more than one epoch above the head.

## Source

- `core/blockchain.go:3433-3478` `reorg` (branches, common ancestor); `:3479-3516` the committed-block guard (`:3498` "stop reorg", `:3504`, `:3513` "Impossible reorg"); `:3600-3615` the new branch is made the head block by block (`writeHeadBlock`); `:3625-3640` index entries above the new head are deleted (`DeleteCanonicalHash`); `:134-140` `committedBlocker`.
- `core/blockchain.go:3281-3290` the same guard before state recovery of a side chain.
- `consensus/XDPoS/engines/engine_v2/utils.go:476-528` `processQC`, `:530-598` `commitBlocks`; `engine.go:3287` `GetLatestCommittedBlockInfo`; `consensus/XDPoS/xdpos.go:434` `LatestCommittedBlock`.
- `core/blockchain.go:1194-1206` `SetHead` (`:1203` `InvalidateCaches`), `:1436-1560` `setHeadBeyondRoot` (`:1501-1521` `delFn` deletes bodies and receipts); `engine_v2/engine.go:3455` `InvalidateCaches`.
- `core/rawdb/accessors_chain.go:54`, `:61` canonical index write and delete.
- Findings: F-2026-19773 (Hacken F-19773), CertiK XDC-08: a reorg could revert a committed V2 block.

## Networks

V2 networks above their switch block (floor). `set-head` and reorg on all.

## Rust

`xone_sync::chain::reorg::{plan, check_floor, Plan, ReorgError}` (pure), `Chain::adopt` in `chain/insert.rs`, `chain/set_head.rs`, `Store::{unwind_to(n, Keep | Drop), commit_block(rec, committed), committed()}`, `Core::rewind_below_committed`, `MdbxStore::rewind_below_committed`.

## Vectors

- `tests/vectors/fork_choice.json` `floor/*`: the oracle wraps the engine in the `committedBlocker` interface (`LatestCommittedBlock`) the way geth's own test does. With the committed block set, an alt branch from below it is refused at the block that would become the head (`stop reorg`), from the committed block or above it goes through. The Rust floor is derived from real QC rounds, and its hash equals the label given to the oracle before every scenario.
- `tests/chain.rs::deep_reorg_below_the_committed_block_is_refused`: the malicious deep reorg (alt branch from block 1 below committed block 6, one block past the head): typed error, head, index and state unchanged, the same after a restart.
- `tests/chain.rs::set_head_then_reimport_gives_identical_roots`, `set_head_refusals_and_noop`, `set_head_below_retained_state_is_refused`, `set_head_invalidates_the_consensus_caches`.
- `crates/xone-node/tests/rewind.rs`, `tests/fault/tests/rewind.rs`: the rewind below the committed block, its refusals, and a kill at each step.
- Mutant: a store that forgets the committed block lets the same vector drop block 6 (`planted_bugs_are_caught`); a store whose unwind does nothing cannot adopt the sibling branch.

## Not covered

- `MAX_ATOMIC_UNWIND` (ADR-005 open question 5): the unwind is one transaction of any depth here.
