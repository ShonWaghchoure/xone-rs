# White paper v0.6 activation record and runbook (chains 5150 and 5051)

This page records the white paper v0.6 post-quantum activations on chain 5150 and on QNet (chain 5051): the two fork rows, what was checked at each row, how the rows were scheduled, the incidents met on the way and their fixes, and the gaps that stay open. The rules themselves are in [`spec/consensus/pq-v06-params.md`](../../spec/consensus/pq-v06-params.md) and [`spec/consensus/pq-v06-block-format.md`](../../spec/consensus/pq-v06-block-format.md). Every difference between chain 5150 and the paper is listed in [`chain-5150-vs-wp-v06.md`](chain-5150-vs-wp-v06.md). Nothing here applies to XDC mainnet or Apothem.

The two rows:

- `pqV06SealProofBlock` (row A): from this block every seal carries the v0.6 seal proof.
- `pqLeanSigV06Block` (row B): from this block scheme `0x0017` (leanSig over Poseidon1, KoalaBear) is valid, the `0x0101` verify precompile charges its full price, and the `PQRegistry` runtime is replaced in place by the leanSig runtime.

Both rows sit on epoch switches. Row B is 1,800 blocks after row A: two epochs of 900 on 5051, twenty epochs of 90 on 5150.

## Activation record

| Chain | Row A `pqV06SealProofBlock` | Row B `pqLeanSigV06Block` | Date | Result |
|---|---:|---:|---|---|
| 5150 | 29,250 (epoch 325) | 31,050 (epoch 345) | 26 Dec 2026 | Activated. See the checks below. |
| 5051 | 105,300 (epoch 117) | 107,100 (epoch 119) | 26 Dec 2026 | Row A passed. Row B: see the TODO line below. |

### Chain 5150

| Check | Result |
|---|---|
| Same block hash on every client at row A and at row A + 10 | Pass |
| Same block hash on every client at row B and at row B + 10 | Pass |
| `0x0101` with a valid `0x0017` vector before row B | 5,000 gas, rejected (flat rejection price) |
| `0x0101` with the same vector from row B | 50,006 gas, accepted |
| `0x0101` with one signature bit flipped, from row B | Rejected |
| `PQRegistry` code at row B | Changed at the row to the leanSig runtime |

### Chain 5051

| Check | Result |
|---|---|
| Same block hash at row A on all 15 endpoints | Pass: `0xef85e414…` at 105,300 |
| Same block hash at row A + 10 on all 15 endpoints | Pass: `0x61690368…` at 105,310 |
| Seal-proof blocks sealed by every client after row A | Pass |
| Row B | TODO(row B, 5051): result at 107,100 and 107,110 (same hash on all endpoints?), `0x0101` gas before and after, flipped signature, `PQRegistry` code change. |

## Runbook

### How the rows were scheduled

1. The rows are two genesis config keys, `pqV06SealProofBlock` and `pqLeanSigV06Block`, in the chain's genesis JSON (`crates/xone-chainspec/src/lib.rs`, `PQ_V06_SEAL_PROOF_BLOCK_KEY` and `PQ_LEANSIG_V06_BLOCK_KEY`).
2. Each node gets an edited copy of its genesis file (copy-on-write). The original file stays as it was, so a node can go back to it.
3. The fork rows are not part of the genesis block, so the genesis hash does not change. Check it on each node after the edit: it must equal the hash before the edit.
4. Pick each row on an epoch switch, far enough ahead that every node can take it and be checked before the deadline (below).

### How each client takes a new row

| Client | How |
|---|---|
| xOneRS | Restart with the edited genesis and `--chainspec.update`. The node records a changed schedule only if every change lies ahead of its head; a change at a rule that is already active is refused. |
| geth/XDC | Stop the node, run `init` with the edited genesis on the same datadir, start it. |
| xOneGo | The schedule is recorded as a marker in the datadir. A new row ahead of the head is taken from the edited genesis. Moving a row that is already recorded to an earlier block needs the client's supported path for that; do not edit the marker by hand. |
| Other clients | Their own documented path to reload a genesis config with a new fork row. |

### Order

1. One node at a time. Never restart two validators together.
2. After each restart, verify that node (next section) before the next node.
3. Validators last, after the full nodes of each client have taken the rows.

### Verification per node

- The node reports both rows in its schedule (for example `XDPoS_getPqSchedule`, or the client's equivalent).
- The genesis hash is unchanged.
- The node is back at the chain tip, with peers, and its head hash equals the other clients' head hash at the same height.
- A validator seals its next eligible turn.

### Deadlines

Set a block, before row A, by which every running node must show both rows. On 5150 this was block 28,950 (row A 29,250). On 5051 it was block 105,000 (row A 105,300).

### If a client is not ready

Do not activate with a client that is not ready. Move both rows forward by whole epochs (a whole number of epochs: a multiple of 900 blocks on 5051, of 90 on 5150), keep row B two epochs after row A, and repeat the procedure above on every node. A row may only move while it is still ahead of the head of every node.

## Incidents and fixes

| Incident | Fix |
|---|---|
| go-ethereum (geth/XDC) refused quorum certificate items that carried only a post-quantum signature, with no ECDSA part. | Fixed in go-ethereum #2438. |
| Rattle: the sidecar fetch over eth/111 and the peer keeper needed fixes before the client could follow the seal-proof blocks. | Fixed in the Rattle client before the 5150 rows. |
| xOneTS: each Stage 4 vote signer was resolved again by every key at every site, which slowed vote handling after the rows. | Signer cache: the signer is resolved once (commit `1308659`). |
| xOneC and xOneCZ: the epoch start of a block was walked again for each vote. | Epoch-start cache: the epoch is found once (commits `fb7ba60` in xOneC and `8d1de20` in xOneCZ). |
| xOneGo: a rebuild below the rows was not bounded, and a stalled head did not catch up. | Bounded rebuild and a stall watchdog (commit `67b39a8`). |
| Sidecar entry cap: entries for epochs that are not yet proven count against the cap. | Open follow-up. |

## Known gaps

- The `0x0017` transaction receipt is not recorded. There is no funded post-quantum frame key on 5150 or 5051 to send the transaction from. Fund one, send the transaction, and record its receipt here.
- The 5051 row B result is pending (TODO line above).
